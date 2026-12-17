"""Explainable, read-only correlations over the workspace's existing alerts."""

from datetime import timedelta

from monitor.domain.models import utc_now


def preview_correlations(conn, workspace):
    end = utc_now()
    start = end - timedelta(hours=1)
    limit = 20000
    sample_size = conn.execute("""SELECT COUNT(*) FROM (
        SELECT 1 FROM soc_alerts WHERE workspace_id=? AND occurred_at>=? AND occurred_at<?
        AND status<>'suppressed' AND COALESCE(src_ip,'')<>'' AND COALESCE(dst_ip,'')<>''
        LIMIT ?
    )""", (workspace, start.isoformat(), end.isoformat(), limit + 1)).fetchone()[0]
    rows = conn.execute("""
        WITH sample AS (
            SELECT src_ip, dst_ip, source, datetime(
                (CAST(strftime('%s', occurred_at) AS INTEGER) / 600) * 600, 'unixepoch'
            ) AS bucket
            FROM soc_alerts
            WHERE workspace_id=? AND occurred_at>=? AND occurred_at<?
                AND status<>'suppressed' AND COALESCE(src_ip,'')<>'' AND COALESCE(dst_ip,'')<>''
            ORDER BY occurred_at DESC,id DESC LIMIT ?
        ), matches AS (
            SELECT 'target_fanout' AS model,src_ip,NULL AS dst_ip,bucket,COUNT(*) AS alert_count,
                COUNT(DISTINCT dst_ip) AS evidence_count
            FROM sample WHERE bucket IS NOT NULL GROUP BY src_ip,bucket
            HAVING COUNT(*)>=10 AND COUNT(DISTINCT dst_ip)>=5
            UNION ALL
            SELECT 'multi_sensor',src_ip,dst_ip,bucket,COUNT(*),COUNT(DISTINCT NULLIF(source,''))
            FROM sample WHERE bucket IS NOT NULL GROUP BY src_ip,dst_ip,bucket
            HAVING COUNT(*)>=4 AND COUNT(DISTINCT NULLIF(source,''))>=2
        )
        SELECT * FROM matches ORDER BY bucket DESC, evidence_count DESC, alert_count DESC, model,src_ip,dst_ip
        LIMIT 51
    """, (workspace, start.isoformat(), end.isoformat(), limit)).fetchall()
    return {
        "matches": [{**dict(row), "bucket": row["bucket"].replace(" ", "T") + "Z"} for row in rows[:50]],
        "sample_size": min(sample_size, limit),
        "sample_limited": sample_size > limit,
        "results_limited": len(rows) > 50,
    }
