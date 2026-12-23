# /// script
# requires-python = ">=3.10"
# dependencies = ["mcp>=1.2,<2", "pyodbc>=5"]
# ///
"""MCP server for a local SQL Server over Windows Authentication (ODBC)."""
import os
import re
import datetime
import decimal
import uuid

import pyodbc
from mcp.server.fastmcp import FastMCP

SERVER = os.environ.get("LOCAL_SQL_SERVER", "localhost")
DEFAULT_DB = os.environ.get("LOCAL_SQL_DATABASE", "master")
# The newest installed Microsoft driver; new machines get 18, older ones often only have 17.
DRIVER = os.environ.get("LOCAL_SQL_DRIVER") or next(
    (d for d in ("ODBC Driver 18 for SQL Server", "ODBC Driver 17 for SQL Server") if d in pyodbc.drivers()),
    "ODBC Driver 18 for SQL Server",
)
MAX_RESULT_SETS = 20

mcp = FastMCP("local-sql-server")

# Anything that can change state, or run dynamic/unknown code.
_WRITE = re.compile(
    r"\b(insert|update|delete|merge|drop|alter|create|truncate|exec|execute|into|"
    r"grant|revoke|deny|backup|restore|shutdown|kill|dbcc|bulk|openrowset|use)\b",
    re.I,
)


def _connect(database: str | None) -> pyodbc.Connection:
    cs = (
        f"DRIVER={{{DRIVER}}};SERVER={SERVER};DATABASE={database or DEFAULT_DB};"
        "Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes"
    )
    return pyodbc.connect(cs, timeout=15)


def _jsonable(v):
    if isinstance(v, (datetime.datetime, datetime.date, datetime.time)):
        return v.isoformat()
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, (bytes, bytearray)):
        return "0x" + bytes(v).hex()
    if isinstance(v, uuid.UUID):
        return str(v)
    return v


def _result_set(cur, limit: int) -> dict:
    cols = [c[0] for c in cur.description]
    rows = cur.fetchmany(limit + 1)
    return {
        "columns": cols,
        "rows": [{c: _jsonable(v) for c, v in zip(cols, r)} for r in rows[:limit]],
        "truncated": len(rows) > limit,
    }


def _run(sql: str, params: list | None, database: str | None, limit: int, commit: bool):
    with _connect(database) as conn:
        cur = conn.cursor()
        cur.execute(sql, params or [])
        sets, affected, total = [], [], 0
        # Walk the whole batch: an error in a later statement is only raised by nextset().
        while True:
            if cur.description is None:
                if cur.rowcount >= 0:
                    affected.append(cur.rowcount)
            else:
                total += 1
                if total <= MAX_RESULT_SETS:
                    sets.append(_result_set(cur, limit))
            if not cur.nextset():
                break
        if commit:
            conn.commit()
        if total == 1:
            return sets[0]
        if total:
            return {"result_set_count": total, "result_sets": sets}
        return {"rows_affected": affected[0] if len(affected) == 1 else affected or -1}


@mcp.tool()
def execute_sql_query(
    query: str,
    database: str | None = None,
    params: list | None = None,
    limit: int = 200,
    confirm: bool = False,
) -> dict:
    """Run T-SQL on the local SQL Server (Windows auth). Returns every result set (at most 20). Read-only by default:
    statements containing write/DDL/EXEC/INTO keywords are refused unless confirm=true.
    `params` are positional values bound to `?` placeholders. `database` overrides the default."""
    if not confirm and _WRITE.search(re.sub(r"'(?:[^']|'')*'", "''", query)):
        return {
            "error": "APPROVAL REQUIRED: query may modify data or run dynamic code. "
            "Re-run with confirm=true after the user approves."
        }
    return _run(query, params, database, limit, commit=confirm)


@mcp.tool()
def list_databases() -> dict:
    """List databases on the local SQL Server."""
    return _run(
        "SELECT name, state_desc, recovery_model_desc, create_date FROM sys.databases ORDER BY name",
        None, "master", 1000, False,
    )


@mcp.tool()
def list_tables(database: str | None = None, schema: str | None = None) -> dict:
    """List tables (schema-qualified) in a database, optionally filtered by schema."""
    sql = "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_TYPE='BASE TABLE'"
    params = []
    if schema:
        sql += " AND TABLE_SCHEMA = ?"
        params.append(schema)
    return _run(sql + " ORDER BY 1, 2", params, database, 5000, False)


@mcp.tool()
def describe_table(table: str, database: str | None = None, schema: str = "dbo") -> dict:
    """Columns, types, nullability, defaults and primary-key membership for a table."""
    sql = """
    SELECT c.COLUMN_NAME, c.DATA_TYPE, c.CHARACTER_MAXIMUM_LENGTH, c.NUMERIC_PRECISION,
           c.NUMERIC_SCALE, c.IS_NULLABLE, c.COLUMN_DEFAULT,
           CASE WHEN pk.COLUMN_NAME IS NULL THEN 0 ELSE 1 END AS is_primary_key
    FROM INFORMATION_SCHEMA.COLUMNS c
    LEFT JOIN (
        SELECT kcu.TABLE_SCHEMA, kcu.TABLE_NAME, kcu.COLUMN_NAME
        FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc
        JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE kcu
          ON kcu.CONSTRAINT_NAME = tc.CONSTRAINT_NAME AND kcu.TABLE_SCHEMA = tc.TABLE_SCHEMA
        WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY'
    ) pk ON pk.TABLE_SCHEMA = c.TABLE_SCHEMA AND pk.TABLE_NAME = c.TABLE_NAME
        AND pk.COLUMN_NAME = c.COLUMN_NAME
    WHERE c.TABLE_SCHEMA = ? AND c.TABLE_NAME = ?
    ORDER BY c.ORDINAL_POSITION
    """
    return _run(sql, [schema, table], database, 1000, False)


if __name__ == "__main__":
    mcp.run()
