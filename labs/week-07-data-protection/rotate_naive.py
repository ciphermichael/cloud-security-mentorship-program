"""A rotation that looks reasonable and causes outages. Do not copy it."""


def rotate(store, database):
    current = store.get("AWSCURRENT")
    password = store.random_password(exclude='/"@ ')
    database.set_password(current["user"], password)
    store.put_pending(current["user"], password)
    store.promote()
