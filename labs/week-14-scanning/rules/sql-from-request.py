def examples(request, db):
    name = request.query["name"]
    # ruleid: sql-from-request
    db.execute(f"SELECT * FROM tickets WHERE name = '{name}'")
    # ruleid: sql-from-request
    db.execute("SELECT * FROM tickets WHERE name = '" + request.query.get("name") + "'")
    # ruleid: sql-from-request
    db.execute("SELECT * FROM tickets WHERE name = '%s'" % name)
    # ok: sql-from-request
    db.execute("SELECT * FROM tickets WHERE name = ?", (name,))
    number = int(request.query["number"])
    # ok: sql-from-request
    db.execute(f"SELECT * FROM tickets WHERE number = {number}")
    table = "tickets"
    # ok: sql-from-request
    db.execute(f"SELECT * FROM {table}")
