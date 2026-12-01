import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from testcontainers.postgres import PostgresContainer

from app.database import Base
from app.models import Project, ScanTask, Finding


@pytest.fixture(scope="session")
def postgres_engine():
    with PostgresContainer(
        "postgres:16-alpine",
        username="test_user",
        password="test_password",
        dbname="test_db",
        driver="psycopg",
    ) as postgres:
        engine = create_engine(postgres.get_connection_url())

        yield engine

        engine.dispose()


@pytest.fixture()
def db_session(postgres_engine):
    Base.metadata.create_all(bind=postgres_engine)

    TestingSessionLocal = sessionmaker(
        bind=postgres_engine,
        autoflush=False,
        autocommit=False,
    )

    session = TestingSessionLocal()

    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=postgres_engine)


def test_postgres_connection(postgres_engine):
    with postgres_engine.connect() as connection:
        result = connection.execute(text("SELECT 1"))

    assert result.scalar() == 1


def test_project_persistence(db_session, postgres_engine):
    project = Project(
        name="integration-project",
        source_code="print('Hello PostgreSQL')",
    )

    db_session.add(project)
    db_session.commit()
    project_id = project.id

    with sessionmaker(bind=postgres_engine)() as verification_session:
        saved_project = verification_session.get(Project, project_id)

        assert saved_project is not None
        assert saved_project.name == "integration-project"
        assert saved_project.source_code == "print('Hello PostgreSQL')"


def test_project_scan_finding_relationship(db_session):
    project = Project(
        name="relationship-project",
        source_code="user.innerHTML = input_value",
    )

    scan = ScanTask(
        project=project,
        status="completed",
    )

    finding = Finding(
        scan=scan,
        rule_id="SAST-XSS-001",
        title="Potential XSS vulnerability",
        description="Unsafe use of innerHTML",
        severity="high",
        file_path="example.py",
        line_number=1,
        code_snippet="user.innerHTML = input_value",
    )

    db_session.add(project)
    db_session.commit()

    saved_project = db_session.get(Project, project.id)

    assert len(saved_project.scans) == 1
    assert saved_project.scans[0].status == "completed"
    assert len(saved_project.scans[0].findings) == 1
    assert saved_project.scans[0].findings[0].rule_id == "SAST-XSS-001"
