import json
from datetime import timedelta
from monitor.api.app import create_app
from monitor.common.config import Settings
from monitor.domain.models import utc_now
from monitor.infrastructure.database import Database
from monitor.workers import maintenance_worker as worker
from monitor.workers import vpn_worker as vpn
from monitor.common.log_inputs import input_settings, effective_input, registered_log_devices


headers = {"Authorization":"Bearer test-secret"}


def setup_app(tmp):
    db = Database(tmp/"ops.db")
    db.initialize()
    cfg = Settings({"api":{"admin_token":"test-secret"}, "log_inputs":{"allowed_roots":[str(tmp)]}},tmp/"base.yaml")
    return db, create_app(cfg,db).test_client(),cfg


def add_event(c,key):
    c.execute("""INSERT INTO security_events(id,raw_hash,source,device_id,occurred_at,received_at,
                 event_type,src_ip,category,severity) VALUES(?,?,'WAF','d','2000','2000','test','1.1.1.1','test','high')""",(key,key))


def test_cursor_skips_evidence_and_progresses(tmp_path):
    db,cl,_=setup_app(tmp_path)
    with db.transaction() as c:
        for i in range(205):
            key=str(i)
            add_event(c,key)
            if i<200:
                c.execute("""INSERT INTO playbook_executions(id,playbook_id,playbook_version,event_id,
                          action_type,status,reason,created_at) VALUES(?,'p','1',?,'notify','ok','test','2000')""",(key,key))
        c.execute("""INSERT INTO policy_decisions(id,event_id,decision,rule_id,reason,window_count,location,created_at)
                     VALUES('d','201','MANUAL_REVIEW','test','test',1,'test','2000')""")
        c.execute("""INSERT INTO review_cases(id,dedup_key,event_id,ip,category,source,status,count,reason,created_at,updated_at)
                  VALUES('r','d','200','1.1.1.1','test','WAF','open',1,'test','2000','2000')""")
    summary={}
    assert worker._delete_events(db,"2020",10,1,stats=summary)==0
    assert summary["protected_events"]==200
    assert worker._delete_events(db,"2020",10,1,stats=summary)==3
    assert summary["protected_events"]==2
    with db.connect() as c:
        assert not c.execute("pragma foreign_key_check").fetchall()
        assert c.execute("select count(*) from security_events").fetchone()[0]==202
    worker.record_cycle(db,summary,0.5)
    worker.record_cycle(db,{"errors":["example"]},0.1)
    url="/api/v1/operations/summary"
    assert cl.get(url).status_code==401
    data=cl.get(url,headers=headers).json["data"]
    assert data["maintenance"]["last_success"] and data["maintenance"]["errors"]==1
    assert "example" not in str(data)


def test_drafts_isolated_revalidated_and_parser_switch(tmp_path):
    db,client,cfg=setup_app(tmp_path)
    base="/api/v1/log-inputs"
    post=lambda path,data:client.post(base+path,json=data,headers=headers)
    target=tmp_path/"192.0.2.18"
    data={"name":"New","parser":"huawei_waf","log_directory":str(target),"log_mask":"*.log"}
    assert post("/drafts",{**data,"log_directory":str(tmp_path.parent/"other")}).status_code==400
    assert post("/drafts",{**data,"log_mask":"*.exe"}).status_code==400
    draft=post("/drafts",data).json["data"]
    assert not target.exists()
    assert client.get(base+"/connected",headers=headers).json["data"]==[]
    assert len(client.get(base,headers=headers).json["data"]["drafts"])==1
    data["draft_id"]=draft["id"]
    assert post("/devices",data).status_code==400
    target.mkdir()
    assert post("/devices",data).status_code==200
    assert not client.get(base,headers=headers).json["data"]["drafts"]
    row=client.get(base+"/connected",headers=headers).json["data"][0]
    assert row["source_ip"]=="192.0.2.18" and row["mode"]=="观察采集"
    path=base+"/devices/"+draft["id"]
    assert client.put(path,json={"parser":"bogus"},headers=headers).status_code==400
    assert client.put(path,json={"parser":"huawei_ips"},headers=headers).status_code==200
    with db.connect() as c:
        inputs=input_settings(c)
        source=effective_input(registered_log_devices(cfg,inputs)[draft["id"]],inputs)
        assert source["parser"]=="huawei_ips" and source["source"]=="HUAWEI_IPS"
    assert client.get(base+"/connected",headers=headers).json["data"][0]["parser"]=="huawei_ips"


def test_orphans_and_notification_summary(tmp_path):
    db,client,_=setup_app(tmp_path)
    with db.transaction() as c:
        c.execute("""insert into review_cases(id,dedup_key,event_id,ip,category,source,status,count,reason,created_at,updated_at)
                    values('r','d','missing','1.1.1.1','test','demo','open',1,'test','2000','2000')""")
        c.execute("insert into notification_logs values('test','secret','configured','no_channel','secret',?)",(utc_now().isoformat(),))
        c.execute("""insert into blacklist_entries(id,ip,desired_state,first_seen_at,last_seen_at,desired_expires_at,category,source)
                     values('b','1.1.1.1','pending_block','2000','2000','2001','test','test')""")
    def reviews(k):return client.get("/api/v1/reviews?status="+k,headers=headers).json["data"]
    assert not reviews("pending") and reviews("missing")[0]["evidence_missing"]
    assert client.post("/api/v1/reviews/r/approve",headers=headers,json={"reason":"test"}).status_code==409
    summary=client.get("/api/v1/operations/summary",headers=headers).json["data"]
    assert summary["blacklist"]=={"expired":1,"queued":0,"missing":0,"total":1}
    assert summary["notice_counts"]=={"no_channel":1} and "secret" not in str(summary)


def test_vpn_policy_source_only_and_logout(tmp_path):
    db,_,_=setup_app(tmp_path)
    t=utc_now()-timedelta(seconds=20)
    line=t.isoformat()+" FW %%01POLICY/6/POLICYPERMIT(l):user-name=testuser,rule-name=SSLVPN_NET,source-ip=10.40.90.8,destination-ip=10.0.0.2"
    assert vpn.named_activity(line)==("testuser","10.40.90.8")
    for bad in [line.replace("testuser","-"),line.replace("user-name","destination-user"),line.replace("SSLVPN","WAN"),
                line.replace("10.40.90","10.40.10"),line.replace("POLICYPERMIT","POLICYDENY")]:
        assert not vpn.named_activity(bad)
    path=tmp_path/"test.log"
    path.write_text(line+"\n",encoding="utf8")
    vpn.reconcile_recent_activity(db,None,"test",str(path),600)
    with db.connect() as c:
        row=c.execute("select * from vpn_sessions where status='active'").fetchone()
        assert row["username"]=="testuser" and row["session_origin"]=="activity" and not row["client_ip"]
    out=utc_now().isoformat()+" FW USERLOGOUT User Name=testuser,Virtual IP=10.40.90.8,Client IP=1.1.1.1,Logout Reason=logout)"
    vpn.process_line(db,None,"test",out)
    vpn.process_line(db,None,"test",line)
    with db.connect() as c:
        assert not c.execute("select 1 from vpn_sessions where status='active'").fetchone()
