# trav-py-01
def read_upload(filename):
# ruleid: path-traversal-unchecked-join-python
    with open("uploads/" + filename) as f:
        return f.read()

# ok: path-traversal-unchecked-join-python
from pathlib import Path

def read_upload(filename):
    base = Path("uploads").resolve()
    target = (base / Path(filename).name).resolve()
    if not target.is_relative_to(base):
        raise ValueError("invalid filename")
    with open(target) as f:
        return f.read()

# trav-py-02
def download(request):
    f = request.args.get("f")
# ruleid: path-traversal-unchecked-join-python
    return send_file(os.path.join(UPLOAD_DIR, f))

# ok: path-traversal-unchecked-join-python
from werkzeug.utils import secure_filename

def download(request):
    f = secure_filename(request.args.get("f", ""))
    return send_file(os.path.join(UPLOAD_DIR, f))

# trav-py-03
def serve_media(path):
# ruleid: path-traversal-unchecked-join-python
    return FileResponse(open(os.path.join(MEDIA_ROOT, path), "rb"))

# ok: path-traversal-unchecked-join-python
from pathlib import Path

def serve_media(path):
    base = Path(MEDIA_ROOT).resolve()
    target = (base / path).resolve()
    if not target.is_relative_to(base):
        raise Http404()
    return FileResponse(open(target, "rb"))

# trav-py-04
def extract(zf, dest, name):
# ruleid: path-traversal-unchecked-join-python
    zf.extractall(dest, members=[name])

# ok: path-traversal-unchecked-join-python
from pathlib import Path

def extract(zf, dest, name):
    base = Path(dest).resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base):
        raise ValueError("unsafe archive member")
    zf.extract(name, dest)

# trav-py-05
def read_log(logname):
# ruleid: path-traversal-unchecked-join-python
    with open(f"/var/log/app/{logname}") as f:
        return f.read()

# ok: path-traversal-unchecked-join-python
import re

def read_log(logname):
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.log", logname):
        raise ValueError("invalid log name")
    with open(f"/var/log/app/{logname}") as f:
        return f.read()
