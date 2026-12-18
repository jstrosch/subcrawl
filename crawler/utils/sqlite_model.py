# © Copyright 2021 HP Development Company, L.P.
import os
from peewee import *
from playhouse.hybrid import hybrid_property
import datetime

# SUBCRAWL_DB lets Docker keep the database on a volume; the default is the old path.
db = SqliteDatabase(os.environ.get('SUBCRAWL_DB') or 'utils/subcrawl.db')


def utcnow():
    """Naive UTC time (what the tables store), without the deprecated utcnow()."""
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


class BaseModel(Model):
    class Meta:
        database = db


class Domain(BaseModel):
    name = CharField(unique=True)
    description = TextField(null=True)


class Url(BaseModel):
    domain = ForeignKeyField(Domain, backref='urls')
    url = CharField()
    status_code = IntegerField()
    title = CharField(null=True)
    sha256 = CharField()
    last_check = DateTimeField(default=utcnow)


class Extension(BaseModel):
    key = CharField()
    value = TextField(null=True)
    url = ForeignKeyField(Url, backref='extensions')


class Tag(BaseModel):
    tag = CharField(unique=True)
    description = TextField(null=True)


class DomainTag(BaseModel):
    domain = ForeignKeyField(Domain, backref='domaintag')
    tag = ForeignKeyField(Tag, backref='domaintag')



class Candidate(BaseModel):
    """A payload MalwareBazaar didn't have when scanned, kept for review before upload."""
    sha256 = CharField(unique=True)
    file_type = TextField(null=True)
    size = IntegerField()
    first_seen = DateTimeField(default=utcnow)
    urls = TextField(default="[]")      # JSON list of every URL it was seen at
    labels = TextField(default="[]")    # JSON list of ClamAV and YARA labels
    urlhaus = CharField(null=True)      # URLhaus status at scan time
    status = CharField(default="new")   # new | skipped | submitted | known
    reason = TextField(null=True)       # why it was skipped, or the upload answer
    # MalwareBazaar holds uploads before publishing them; `submit.py status` fills these.
    submitted_at = DateTimeField(null=True)
    published_at = DateTimeField(null=True)  # first time our check saw it public
    signature = CharField(null=True)         # MalwareBazaar's family name, once public
    tags = TextField(null=True)              # JSON list of tags from the file type, set at scan
    # JSON {url: {"reached": seed|parent|link|manual, "source": label}}: how each URL was found
    origins = TextField(default="{}")


def ensure_tables():
    """Create the tables, and add columns newer code expects (safe to call repeatedly)."""
    db.create_tables([Domain, Url, Extension, Tag, DomainTag, Candidate], safe=True)
    have = {c.name for c in db.get_columns("candidate")}
    missing = [f for f in Candidate._meta.sorted_fields if f.column_name not in have]
    if missing:
        from playhouse.migrate import SqliteMigrator, migrate
        migrator = SqliteMigrator(db)
        migrate(*[migrator.add_column("candidate", f.column_name, f) for f in missing])
