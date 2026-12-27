# cmdi-py-01
def ping(host):
# ruleid: os-command-injection-shell-string-python
    os.system("ping -c 1 " + host)

# ok: os-command-injection-shell-string-python
def ping(host):
    subprocess.run(["ping", "-c", "1", host], check=False)

# cmdi-py-02
def archive(name):
# ruleid: os-command-injection-shell-string-python
    subprocess.run(f"tar -czf {name}.tar.gz {name}", shell=True)

# ok: os-command-injection-shell-string-python
def archive(name):
    subprocess.run(["tar", "-czf", f"{name}.tar.gz", name])

# cmdi-py-03
def to_png(filename):
# ruleid: os-command-injection-shell-string-python
    return os.popen("convert " + filename + " out.png").read()

# ok: os-command-injection-shell-string-python
def to_png(filename):
    subprocess.run(["convert", filename, "out.png"], check=True)

# cmdi-py-04
def search_log(term):
# ruleid: os-command-injection-shell-string-python
    subprocess.call("grep %s access.log" % term, shell=True)

# ok: os-command-injection-shell-string-python
def search_log(term):
    subprocess.call(["grep", term, "access.log"])

# cmdi-py-05
def make_thumbnail(upload_path, thumb_path):
# ruleid: os-command-injection-shell-string-python
    os.system(f"convert {upload_path} -resize 50% {thumb_path}")

# ok: os-command-injection-shell-string-python
def make_thumbnail(upload_path, thumb_path):
    subprocess.run(
        ["convert", upload_path, "-resize", "50%", thumb_path], check=True
    )
