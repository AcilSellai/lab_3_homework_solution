"""Exercise 1: Access Control Models (DAC, RBAC, MAC and ABAC)."""

from datetime import time

# ---------------- Part A: Discretionary Access Control (DAC) ----------------

users = ["Alice", "Bob", "Charlie"]

resources = {
    "grades.txt": {
        "owner": "Alice",
        "permissions": {}
    }
}


def grant_access(owner, resource, user, permission):
    """Allow a resource owner to grant read/write access to another user."""
    if resource not in resources:
        print("Resource does not exist.")
        return False

    if resources[resource]["owner"] != owner:
        print("Only the resource owner can grant access.")
        return False

    if user not in users or permission not in {"read", "write"}:
        print("Invalid user or permission.")
        return False

    resources[resource]["permissions"].setdefault(user, set()).add(permission)
    print(f"{permission} permission granted to {user}.")
    return True


def check_dac_access(user, resource, permission):
    """Check whether a user has the requested permission."""
    if resource not in resources or permission not in {"read", "write"}:
        return False

    resource_data = resources[resource]

    if user == resource_data["owner"]:
        return True

    return permission in resource_data["permissions"].get(user, set())


# ---------------- Part B: Role-Based Access Control (RBAC) ----------------

roles = {
    "Student": {"view_courses", "submit_assignment"},
    "Teacher": {"view_courses", "view_grades", "edit_grades"},
    "Administrator": {
        "view_courses", "view_grades", "edit_grades", "manage_users"
    }
}

user_roles = {
    "Alice": "Student",
    "Bob": "Teacher",
    "Charlie": "Administrator"
}


def check_rbac_access(user, permission):
    """Check a permission through the user's assigned role."""
    if user not in user_roles:
        return False

    role = user_roles[user]
    return permission in roles.get(role, set())


# ---------------- Part C: Mandatory Access Control (MAC) ----------------

security_levels = {
    "Public": 1,
    "Confidential": 2,
    "Restricted": 3
}

resource_labels = {
    "courses.txt": "Public",
    "student_records.txt": "Confidential",
    "exam_answers.txt": "Restricted"
}

user_clearance = {
    "Alice": 1,
    "Bob": 2,
    "Charlie": 3
}


def check_mac_access(user, resource):
    """Grant access when user clearance is at least the resource level."""
    if user not in user_clearance or resource not in resource_labels:
        return False

    required_level = security_levels[resource_labels[resource]]
    return user_clearance[user] >= required_level


# ---------------- Part C: Attribute-Based Access Control (ABAC) ------------

def check_abac_access(user, department, role, access_time):
    """Allow exam-document access to CS teachers from 08:00 through 17:00."""
    permitted_start = time(8, 0)
    permitted_end = time(17, 0)

    return (
        user in users
        and department == "Computer Science"
        and role == "Teacher"
        and permitted_start <= access_time <= permitted_end
    )


# ---------------- Demonstration / test cases ----------------

if __name__ == "__main__":
    print("=== DAC ===")
    print("Bob before grant:", check_dac_access("Bob", "grades.txt", "read"))
    grant_access("Alice", "grades.txt", "Bob", "read")
    print("Bob after grant:", check_dac_access("Bob", "grades.txt", "read"))
    print("Charlie:", check_dac_access("Charlie", "grades.txt", "read"))

    print("\\n=== RBAC ===")
    print("Student can edit grades:",
          check_rbac_access("Alice", "edit_grades"))
    print("Teacher can view grades:",
          check_rbac_access("Bob", "view_grades"))

    print("\\n=== MAC ===")
    print("Alice accessing public:",
          check_mac_access("Alice", "courses.txt"))
    print("Alice accessing restricted:",
          check_mac_access("Alice", "exam_answers.txt"))

    print("\\n=== ABAC ===")
    print("Qualified teacher at 10:00:",
          check_abac_access("Bob", "Computer Science", "Teacher", time(10, 0)))
    print("Student in Medicine at 10:00:",
          check_abac_access("Alice", "Medicine", "Student", time(10, 0)))

    print("\\n=== RBAC vs ABAC ===")
    print("RBAC (Bob can view grades):",
          check_rbac_access("Bob", "view_grades"))
    print("ABAC (Bob meets exam policy):",
          check_abac_access("Bob", "Computer Science", "Teacher", time(10, 0)))
