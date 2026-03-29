#!/usr/bin/env python3
"""Access Control List (ACL) engine with inheritance and deny rules."""
import sys

class ACLEntry:
    def __init__(self, principal, permission, effect="allow"):
        self.principal, self.permission, self.effect = principal, permission, effect

class ACL:
    def __init__(self): self.entries = []; self.parent = None
    def allow(self, principal, permission):
        self.entries.append(ACLEntry(principal, permission, "allow"))
    def deny(self, principal, permission):
        self.entries.append(ACLEntry(principal, permission, "deny"))
    def check(self, principal, permission):
        for e in reversed(self.entries):
            if (e.principal == principal or e.principal == "*") and (e.permission == permission or e.permission == "*"):
                return e.effect == "allow"
        if self.parent: return self.parent.check(principal, permission)
        return False
    def set_parent(self, parent): self.parent = parent

class Resource:
    def __init__(self, name, acl=None):
        self.name, self.acl = name, acl or ACL()
        self.children = {}
    def add_child(self, name):
        child = Resource(name); child.acl.set_parent(self.acl)
        self.children[name] = child; return child
    def check(self, principal, permission):
        return self.acl.check(principal, permission)

def main():
    if len(sys.argv) < 2: print("Usage: acl_engine.py <demo|test>"); return
    if sys.argv[1] == "test":
        acl = ACL()
        acl.allow("alice", "read"); acl.allow("alice", "write")
        acl.allow("bob", "read"); acl.deny("bob", "write")
        assert acl.check("alice", "read"); assert acl.check("alice", "write")
        assert acl.check("bob", "read"); assert not acl.check("bob", "write")
        assert not acl.check("carol", "read")  # no entry
        # Wildcard
        acl2 = ACL(); acl2.allow("admin", "*")
        assert acl2.check("admin", "anything")
        acl3 = ACL(); acl3.allow("*", "read")
        assert acl3.check("anyone", "read")
        # Inheritance
        root = Resource("root"); root.acl.allow("alice", "read")
        child = root.add_child("docs")
        assert child.check("alice", "read")  # inherited
        child.acl.deny("alice", "read")
        assert not child.check("alice", "read")  # overridden
        # Deny overrides later
        acl4 = ACL(); acl4.allow("user", "write"); acl4.deny("user", "write")
        assert not acl4.check("user", "write")  # last entry wins
        print("All tests passed!")
    else:
        root = Resource("root"); root.acl.allow("*", "read"); root.acl.deny("guest", "write")
        print(f"guest read: {root.check('guest', 'read')}"); print(f"guest write: {root.check('guest', 'write')}")

if __name__ == "__main__": main()
