# Point every test at a throwaway database, never the tracked utils/subcrawl.db.
# Runs before test modules import utils (which opens the database).
import os
import tempfile

os.environ.setdefault("SUBCRAWL_DB", os.path.join(tempfile.mkdtemp(prefix="subcrawl-test-"), "subcrawl.db"))
