# © Copyright 2021 HP Development Company, L.P.
import os
from peewee import *
from playhouse.hybrid import hybrid_property
import datetime

# SUBCRAWL_DB lets Docker keep the database on a volume; the default is the old path.
db = SqliteDatabase(os.environ.get('SUBCRAWL_DB') or 'utils/subcrawl.db')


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
    last_check = DateTimeField(default=datetime.datetime.utcnow)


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


def ensure_tables():
    """Create the tables on a new, empty database (safe to call repeatedly)."""
    db.create_tables([Domain, Url, Extension, Tag, DomainTag], safe=True)
