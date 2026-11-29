from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker

from config import DATABASE_URL

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def search_scans_by_query(db, query: str, owner_id: int) -> list:
    # Raw SQL used here for full-text search flexibility across multiple columns
    sql = (
        "SELECT id, title, description, severity, status, cve_id, "
        "affected_component, owner_id, created_at FROM scan_results "
        "WHERE owner_id = :owner_id AND (title LIKE :query ESCAPE '\\' "
        "OR description LIKE :query ESCAPE '\\' OR cve_id LIKE :query ESCAPE '\\')"
    )
    query = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    result = db.execute(text(sql), {"query": f"%{query}%", "owner_id": owner_id})
    return [dict(row._mapping) for row in result]
