from . import utils

def get_user_by_username(cur, username):
    cur.execute(
        "SELECT id, username, password, is_disabled, role FROM users WHERE username = %s",
        (username,)
    )
    return cur.fetchone()

def get_all_users(cur):
    cur.execute(
        "SELECT id, username, is_disabled, role FROM users ORDER BY id"
    )
    return cur.fetchall()

def set_user_disabled(cur, user_id, disabled):
    cur.execute(
        "UPDATE users SET is_disabled = %s WHERE id = %s",
        (disabled, user_id)
    )
