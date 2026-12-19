# The first-login example

The smallest policy directory that the first end-to-end login needs: one
admin, one person, one delegated tag and one machine. It loads with no
findings. Each test of a rule changes one thing in a copy of it.

`admins.chain.json` and `privileged.sig.json` stand in for the signed files
until the signing tools write them: C1 requires them to exist, and the loader
does not read them.
