# secret-py-01
# ruleid: hardcoded-secret-literal-assignment-python
API_KEY = "not a real api key only for a unit test"

def call_billing_api():
    return requests.get(BILLING_URL, headers={"Authorization": API_KEY})

# ok: hardcoded-secret-literal-assignment-python
import os

API_KEY = os.environ["BILLING_API_KEY"]

def call_billing_api():
    return requests.get(BILLING_URL, headers={"Authorization": API_KEY})

# secret-py-02
# settings.py
DATABASES = {
# ruleid: hardcoded-secret-literal-dict-key-python
    "default": {
        "PASSWORD": "not a real db pw only for a unit test",
    }
}

# ok: hardcoded-secret-literal-dict-key-python
# settings.py
import os

DATABASES = {
    "default": {
        "PASSWORD": os.environ["DB_PASSWORD"],
    }
}

# secret-py-03
# ruleid: hardcoded-secret-literal-assignment-python
AWS_SECRET_ACCESS_KEY = "not a real aws secret only for a unit test"

def s3_client():
    return boto3.client("s3", aws_secret_access_key=AWS_SECRET_ACCESS_KEY)

# ok: hardcoded-secret-literal-assignment-python
def s3_client():
    # credentials come from the instance role / env vars, never a literal
    return boto3.client("s3")

# secret-py-04
# settings.py
# ruleid: hardcoded-secret-literal-assignment-python
SECRET_KEY = "not a real django secret only for a unit test"

# ok: hardcoded-secret-literal-assignment-python
# settings.py
import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

# secret-py-05
# ruleid: hardcoded-secret-literal-assignment-python
SMTP_PASSWORD = "not a real smtp pw only for a unit test"

def send_mail(msg):
    server.login(SMTP_USER, SMTP_PASSWORD)
    server.send_message(msg)

# ok: hardcoded-secret-literal-assignment-python
import os

SMTP_PASSWORD = os.environ["SMTP_PASSWORD"]

def send_mail(msg):
    server.login(SMTP_USER, SMTP_PASSWORD)
    server.send_message(msg)
