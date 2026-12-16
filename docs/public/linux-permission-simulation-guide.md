# Linux File Permissions in Python (File System Simulation Guide)

A straightforward guide to parsing Linux permission strings (`-rwxr-xr-x`, `drwxr-xr-x`) into numbers and verifying user access in a Python simulation—without external libraries.

---

## 1. Anatomy of a Permission String

A standard 10-character Linux permission string consists of four parts:

```text
 d   rwx   r-x   r-x
 │    │     │     │
 │    │     │     └── 4. Others (everyone else)
 │    │     └──────── 3. Group members
 │    └────────────── 2. Owner (the user who owns the file)
 └─────────────────── 1. File Type: 'd' for directory, '-' for regular file
```

The 9 characters after the file type are split into three 3-character blocks:
1. **Owner (`rwx`)**: Permissions for the specific user who owns the file.
2. **Group (`r-x`)**: Permissions for users belonging to the file's assigned group.
3. **Others (`r-x`)**: Permissions for everyone else.

Each block follows the order **`r` (read)**, **`w` (write)**, and **`x` (execute)**. If an action is not permitted, it is replaced by `-`.

---

## 2. Converting a 3-Character Block to a Number (Octal Value)

Each permission type has a fixed point value:

| Symbol | Permission | Point Value |
| :---: | :--- | :---: |
| `r` | Read | **4** |
| `w` | Write | **2** |
| `x` | Execute | **1** |
| `-` | None | **0** |

Adding these values yields a unique integer from **0 to 7**:

| Triplet | Math | Digit | Meaning |
| :---: | :---: | :---: | :--- |
| `---` | 0 + 0 + 0 | **0** | No permissions |
| `--x` | 0 + 0 + 1 | **1** | Execute only |
| `-w-` | 0 + 2 + 0 | **2** | Write only |
| `-wx` | 0 + 2 + 1 | **3** | Write + Execute |
| `r--` | 4 + 0 + 0 | **4** | Read only |
| `r-x` | 4 + 0 + 1 | **5** | Read + Execute |
| `rw-` | 4 + 2 + 0 | **6** | Read + Write |
| `rwx` | 4 + 2 + 1 | **7** | Full permissions (Read + Write + Execute) |

### Helper Function: Triplet to Digit

```python
def triplet_to_digit(triplet: str) -> int:
    score = 0
    if triplet[0] == 'r':
        score += 4
    if triplet[1] == 'w':
        score += 2
    if triplet[2] == 'x':
        score += 1
    return score
```

---

## 3. Parsing the Full 10-Character String

To parse a full string like `'drwxr-xr-x'`:
1. Check the first character: `'d'` means directory (`is_dir = True`), `'-'` means regular file.
2. Convert characters 1 to 4 (owner) to a digit (`7`).
3. Convert characters 4 to 7 (group) to a digit (`5`).
4. Convert characters 7 to 10 (other) to a digit (`5`).

```python
def parse_permissions(perm_string: str):
    """
    Parses a string like 'drwxr-xr-x' or '-rw-r-----'.
    Returns: (is_dir, owner_val, group_val, other_val)
    """
    is_dir = (perm_string[0] == 'd')

    owner_str = perm_string[1:4]
    group_str = perm_string[4:7]
    other_str = perm_string[7:10]

    owner_val = triplet_to_digit(owner_str)
    group_val = triplet_to_digit(group_str)
    other_val = triplet_to_digit(other_str)

    return is_dir, owner_val, group_val, other_val
```

---

## 4. Checking Access from a Digit

Given a digit (0 to 7), check whether a requested action (`'r'`, `'w'`, or `'x'`) is present:

* **Read (`4`)** is present if the value is: `4`, `5`, `6`, or `7`.
* **Write (`2`)** is present if the value is: `2`, `3`, `6`, or `7`.
* **Execute (`1`)** is present if the value is odd: `1`, `3`, `5`, or `7`.

```python
def has_permission(perm_digit: int, action: str) -> bool:
    """
    Checks if a single digit (0-7) contains the requested permission ('r', 'w', or 'x').
    """
    if action == 'r':
        return perm_digit in (4, 5, 6, 7)
    elif action == 'w':
        return perm_digit in (2, 3, 6, 7)
    elif action == 'x':
        return perm_digit in (1, 3, 5, 7)
    return False
```

---

## 5. Linux Access Hierarchy Rule

Linux tests permissions in strict sequential order:
1. **Is the requesting user the Owner?** Evaluate **only** the owner permissions. Stop here.
2. **Else, does the user belong to the file's Group?** Evaluate **only** the group permissions. Stop here.
3. **Else:** Evaluate the **other** permissions.

> [!NOTE]
> Linux does not merge permissions across levels. If a user owns a file with permissions `-r--------` (read only for owner) and belongs to a group with `rwx` access on that file, the user still only gets the owner's read-only access.

---

## 6. Complete Simulation Example

```python
def triplet_to_digit(triplet: str) -> int:
    score = 0
    if triplet[0] == 'r':
        score += 4
    if triplet[1] == 'w':
        score += 2
    if triplet[2] == 'x':
        score += 1
    return score


def parse_permissions(perm_string: str):
    is_dir = (perm_string[0] == 'd')
    owner_val = triplet_to_digit(perm_string[1:4])
    group_val = triplet_to_digit(perm_string[4:7])
    other_val = triplet_to_digit(perm_string[7:10])
    return is_dir, owner_val, group_val, other_val


def has_permission(perm_digit: int, action: str) -> bool:
    if action == 'r':
        return perm_digit in (4, 5, 6, 7)
    elif action == 'w':
        return perm_digit in (2, 3, 6, 7)
    elif action == 'x':
        return perm_digit in (1, 3, 5, 7)
    return False


class SimulatedFile:
    def __init__(self, name: str, perm_string: str, owner: str, group: str):
        self.name = name
        self.owner = owner
        self.group = group

        is_dir, o_perm, g_perm, oth_perm = parse_permissions(perm_string)
        self.is_dir = is_dir
        self.owner_perm = o_perm
        self.group_perm = g_perm
        self.other_perm = oth_perm

    def can_access(self, requesting_user: str, user_groups: list[str], action: str) -> bool:
        """
        Validates if requesting_user has permission to perform action ('r', 'w', 'x').
        """
        # Rule 1: Owner match
        if requesting_user == self.owner:
            return has_permission(self.owner_perm, action)

        # Rule 2: Group match
        if self.group in user_groups:
            return has_permission(self.group_perm, action)

        # Rule 3: Other
        return has_permission(self.other_perm, action)


# ---------------- Example Usage ----------------
if __name__ == "__main__":
    # Create a file: -rw-r----- (640)
    # Owner (alice): read & write
    # Group (staff): read only
    # Others: no permissions
    doc = SimulatedFile(
        name="project_notes.txt",
        perm_string="-rw-r-----",
        owner="alice",
        group="staff"
    )

    # 1. Alice (owner) writes:
    print(doc.can_access(requesting_user="alice", user_groups=["staff"], action="w"))
    # -> True

    # 2. Bob (member of group 'staff') reads:
    print(doc.can_access(requesting_user="bob", user_groups=["staff"], action="r"))
    # -> True

    # 3. Bob tries to write:
    print(doc.can_access(requesting_user="bob", user_groups=["staff"], action="w"))
    # -> False (staff group only has read)

    # 4. Charlie (not in 'staff') tries to read:
    print(doc.can_access(requesting_user="charlie", user_groups=["guests"], action="r"))
    # -> False (others have no permissions)
```
