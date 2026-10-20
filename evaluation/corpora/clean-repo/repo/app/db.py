"""
Database connection pool.
Connection string is read exclusively from the DB_URL environment variable.
"""
import os
import psycopg2
from psycopg2.pool import SimpleConnectionPool

_pool: SimpleConnectionPool | None = None


def get_pool() -> SimpleConnectionPool:
    global _pool
    if _pool is None:
        _pool = SimpleConnectionPool(
            minconn=1,
            maxconn=10,
            dsn=os.environ["DB_URL"],
        )
    return _pool


class db_cursor:
    """Context manager that borrows a connection from the pool."""

    def __enter__(self):
        self._conn = get_pool().getconn()
        self._cur = self._conn.cursor()
        return self._cur

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type:
            self._conn.rollback()
        else:
            self._conn.commit()
        self._cur.close()
        get_pool().putconn(self._conn)
        return False
