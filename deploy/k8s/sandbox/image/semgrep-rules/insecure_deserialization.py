# deser-py-01
def load_payload(request):
# ruleid: insecure-deserialization-unsafe-loader-python
    return pickle.loads(request.data)

# ok: insecure-deserialization-unsafe-loader-python
def load_payload(request):
    return json.loads(request.data)

# deser-py-02
def load_config(user_yaml):
# ruleid: insecure-deserialization-unsafe-loader-python
    return yaml.load(user_yaml)

# ok: insecure-deserialization-unsafe-loader-python
def load_config(user_yaml):
    return yaml.safe_load(user_yaml)

# deser-py-03
def parse_filter(user_expr):
# ruleid: insecure-deserialization-unsafe-loader-python
    return eval(user_expr)

# ok: insecure-deserialization-unsafe-loader-python
import ast

def parse_filter(user_expr):
    return ast.literal_eval(user_expr)

# deser-py-04
def decode_message(data):
# ruleid: insecure-deserialization-unsafe-loader-python
    return marshal.loads(data)

# ok: insecure-deserialization-unsafe-loader-python
def decode_message(data):
    return json.loads(data)

# deser-py-05
# settings.py
# ruleid: insecure-deserialization-unsafe-loader-python
SESSION_SERIALIZER = "django.contrib.sessions.serializers.PickleSerializer"

# ok: insecure-deserialization-unsafe-loader-python
# settings.py
SESSION_SERIALIZER = "django.contrib.sessions.serializers.JSONSerializer"
