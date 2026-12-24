# xss-py-01
def welcome(name):
# ruleid: xss-raw-html-sink-python
    return f"<h1>Welcome {name}</h1>"

# ok: xss-raw-html-sink-python
def welcome(name):
    from markupsafe import escape
    return f"<h1>Welcome {escape(name)}</h1>"

# xss-py-02
def render_comment(comment):
# ruleid: xss-raw-html-sink-python
    return mark_safe(f"<p>{comment}</p>")

# ok: xss-raw-html-sink-python
def render_comment(comment):
    from django.utils.html import escape
    return f"<p>{escape(comment)}</p>"

# xss-py-03
def bio_markup(user_bio):
# ruleid: xss-raw-html-sink-python
    return Markup(user_bio)

# ok: xss-raw-html-sink-python
def bio_markup(user_bio):
    return Markup.escape(user_bio)

# xss-py-04
def search_results_page(query):
# ruleid: xss-raw-html-sink-response-python
    return HTMLResponse(f"<div>Results for {query}</div>")

# ok: xss-raw-html-sink-response-python
def search_results_page(query):
    import html
    return HTMLResponse(f"<div>Results for {html.escape(query)}</div>")

# xss-py-05
def welcome_email(username):
# ruleid: xss-raw-html-sink-python
    return "<p>Hi " + username + "</p>"

# ok: xss-raw-html-sink-python
def welcome_email(username):
    import html
    return "<p>Hi " + html.escape(username) + "</p>"
