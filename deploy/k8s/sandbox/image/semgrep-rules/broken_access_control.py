# bac-py-01
# ruleid: broken-access-control-unguarded-route-decorator-python
@app.route("/admin/delete-user/<user_id>")
def delete_user(user_id):
    db.delete_user(user_id)
    return "ok"

# ok: broken-access-control-unguarded-route-decorator-python
@app.route("/admin/delete-user/<user_id>")
@login_required
def delete_user(user_id):
    if not current_user.is_admin:
        abort(403)
    db.delete_user(user_id)
    return "ok"

# bac-py-02
# ruleid: broken-access-control-unguarded-route-decorator-python
@app.route("/invoices/<id>")
def get_invoice(id):
    return Invoice.query.get(id)

# ok: broken-access-control-unguarded-route-decorator-python
@app.route("/invoices/<id>")
@login_required
def get_invoice(id):
    invoice = Invoice.query.get_or_404(id)
    if invoice.user_id != current_user.id:
        abort(403)
    return invoice

# bac-py-03
# ruleid: broken-access-control-unguarded-route-no-decorator-python
def export_report(request):
    return HttpResponse(build_report())

# ok: broken-access-control-unguarded-route-no-decorator-python
from django.contrib.auth.decorators import permission_required

@permission_required("reports.export", raise_exception=True)
def export_report(request):
    return HttpResponse(build_report())

# bac-py-04
@app.get("/settings")
def settings(request: Request):
# ruleid: broken-access-control-client-supplied-role-python
    if request.headers.get("X-Role") == "admin":
        return admin_settings()
    return user_settings()

# ok: broken-access-control-client-supplied-role-python
@app.get("/settings")
def settings(current_user: User = Depends(get_current_user)):
    if current_user.role == "admin":
        return admin_settings()
    return user_settings()

# bac-py-05
# ruleid: broken-access-control-missing-tenant-scope-python
def get_order(order_id):
    return db.get_order(order_id)

# ok: broken-access-control-missing-tenant-scope-python
def get_order(order_id, current_tenant):
    return db.get_order(order_id, tenant_id=current_tenant.id)
