# The access example

A policy for `bunkhouse access`: a delegated tag, a protected tag with
standing admins, an admin-only tag, a machine with two tags, a group secret,
a root-only secret, a removed secret and a removed person who still owns an
admin account. It passes the checks of one state with follow-ups only.

`admins.chain.json` and `privileged.sig.json` stand in for the signed files.
The tests write a chain of one record and the approval tickets into a copy
of the directory.
