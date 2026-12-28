# sqli-py-01
def find_user(cur, name):
# ruleid: sql-injection-dynamic-query-python
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return cur.fetchone()

# ok: sql-injection-dynamic-query-python
def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchone()

# sqli-py-02
def get_order(cur, order_id):
# ruleid: sql-injection-dynamic-query-python
    cur.execute(f"SELECT * FROM orders WHERE id = {order_id}")
    return cur.fetchone()

# ok: sql-injection-dynamic-query-python
def get_order(cur, order_id):
    cur.execute("SELECT * FROM orders WHERE id = %s", (order_id,))
    return cur.fetchone()

# sqli-py-03
def users_by_email(email):
# ruleid: sql-injection-dynamic-query-python
    return User.objects.raw(
        "SELECT * FROM auth_user WHERE email = '" + email + "'"
    )

# ok: sql-injection-dynamic-query-python
def users_by_email(email):
    return User.objects.raw(
        "SELECT * FROM auth_user WHERE email = %s", [email]
    )

# sqli-py-04
def product_by_sku(conn, sku):
    return conn.execute(
# ruleid: sql-injection-dynamic-query-python
        text("SELECT * FROM products WHERE sku = '" + sku + "'")
    ).fetchone()

# ok: sql-injection-dynamic-query-python
def product_by_sku(conn, sku):
    return conn.execute(
        text("SELECT * FROM products WHERE sku = :sku"), {"sku": sku}
    ).fetchone()

# sqli-py-05
def drop_session(cursor, token):
# ruleid: sql-injection-dynamic-query-python
    cursor.execute(
        "DELETE FROM sessions WHERE token = '{}'".format(token)
    )

# ok: sql-injection-dynamic-query-python
def drop_session(cursor, token):
    cursor.execute("DELETE FROM sessions WHERE token = %s", (token,))
