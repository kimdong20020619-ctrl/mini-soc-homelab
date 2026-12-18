#!/bin/bash
# win11-target(에이전트 003)의 SCA(CIS) 결과를 매니저의 에이전트 DB에서 읽기 전용으로 조회한다.
DB=/var/ossec/queue/db/003.db
echo "== DB $(ls -l --time-style=+%FT%T $DB 2>&1)"
python3 - "$DB" <<'PY'
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
cur = con.cursor()
tabs = [r[0] for r in cur.execute("select name from sqlite_master where type='table' and name like 'sca%'")]
print("== 테이블", tabs)
for r in cur.execute("select * from sca_policy"): print("== 정책", r)
cols = [r[1] for r in cur.execute("pragma table_info(sca_check)")]
print("== 열", cols)
want = [c for c in ("id","title","result","status","reason") if c in cols]
rows = list(cur.execute("select %s from sca_check order by id" % ",".join(want)))
from collections import Counter
print("== 결과 분포", Counter(r[want.index("result")] for r in rows))
for r in rows:
    print(" | ".join(str(x) for x in r))
PY
echo "SUMMARY | SCA 조회 agent 003"
