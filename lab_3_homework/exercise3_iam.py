"""Exercise 3: Menu-driven Identity and Access Management (IAM) application."""

# ---------------- Data: roles, permissions and initial users ----------------

roles = {
    "Student": {"view_courses", "submit_assignment"},
    "Teacher": {"view_courses", "view_grades", "edit_grades"},
    "Administrator": {"manage_users", "view_grades", "edit_grades"}
}

users = {
    "U001": {
        "name": "Alice",
        "role": "Student",
        "department": "Medicine",
        "status": "Active"
    },
    "U002": {
        "name": "Bob",
        "role": "Teacher",
        "department": "Computer Science",
        "status": "Active"
    },
    "U003": {
        "name": "Charlie",
        "role": "Administrator",
        "department": "Administration",
        "status": "Active"
    },
    "U004": {
        "name": "David",
        "role": "Student",
        "department": "Computer Science",
        "status": "Active"
    }
}

audit_log = []


# ---------------- Required application functions --------------------------

def create_user():
    user_id = input("Enter unique user ID: ").strip()

    if not user_id or user_id in users:
        print("Invalid or already existing user ID.")
        return

    name = input("Enter name: ").strip()
    role = input("Enter role (Student/Teacher/Administrator): ").strip()
    department = input("Enter department: ").strip()

    if role not in roles:
        print("Invalid role.")
        return

    users[user_id] = {
        "name": name,
        "role": role,
        "department": department,
        "status": "Active"
    }
    audit_log.append(f"Created account: {user_id}")
    print("User created successfully.")


def change_role():
    user_id = input("Enter user ID: ").strip()

    if user_id not in users:
        print("Unknown user.")
        return

    new_role = input("Enter new role: ").strip()

    if new_role not in roles:
        print("Invalid role.")
        return

    old_role = users[user_id]["role"]
    users[user_id]["role"] = new_role
    audit_log.append(
        f"Changed {user_id} role from {old_role} to {new_role}"
    )
    print("Role updated successfully.")


def display_permissions():
    user_id = input("Enter user ID: ").strip()

    if user_id not in users:
        print("Unknown user.")
        return

    user = users[user_id]
    print("Name:", user["name"])
    print("Role:", user["role"])
    print("Status:", user["status"])

    if user["status"] == "Active":
        print("Permissions:", sorted(roles[user["role"]]))
    else:
        print("Permissions: None (account is inactive)")


def update_user_information():
    user_id = input("Enter user ID: ").strip()

    if user_id not in users:
        print("Unknown user.")
        return

    new_department = input("Enter new department: ").strip()
    old_department = users[user_id]["department"]
    users[user_id]["department"] = new_department

    audit_log.append(
        f"Updated department for {user_id}: "
        f"{old_department} -> {new_department}"
    )
    print("User information updated.")


def deactivate_account():
    user_id = input("Enter user ID: ").strip()

    if user_id not in users:
        print("Unknown user.")
        return

    if users[user_id]["status"] == "Inactive":
        print("Account is already inactive.")
        return

    users[user_id]["status"] = "Inactive"
    audit_log.append(f"Deactivated account: {user_id}")
    print("Account deactivated.")


def display_audit_log():
    print("\\n--- AUDIT LOG ---")

    if not audit_log:
        print("No operations recorded.")
        return

    for entry in audit_log:
        print(entry)


def check_user_access(user_id, permission):
    """Check account status before checking role permissions."""
    if user_id not in users:
        return False

    user = users[user_id]

    if user["status"] != "Active":
        return False

    return permission in roles[user["role"]]


# ---------------- Menu-driven application ----------------------------------

def main():
    while True:
        print("\\n===== UNIVERSITY IAM SYSTEM =====")
        print("1. Create a user")
        print("2. Assign or change a role")
        print("3. Display user permissions")
        print("4. Update user information")
        print("5. Deactivate an account")
        print("6. Display audit log")
        print("0. Exit")

        choice = input("Choose an option: ").strip()

        if choice == "1":
            create_user()
        elif choice == "2":
            change_role()
        elif choice == "3":
            display_permissions()
        elif choice == "4":
            update_user_information()
        elif choice == "5":
            deactivate_account()
        elif choice == "6":
            display_audit_log()
        elif choice == "0":
            print("Exiting IAM system.")
            break
        else:
            print("Invalid menu choice.")


if __name__ == "__main__":
    main()
