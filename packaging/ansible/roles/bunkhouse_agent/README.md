# bunkhouse_agent

An Ansible role that installs the Bunkhouse agent on a Debian, Ubuntu or RHEL-family
machine and enrolls it, or removes it. It does what `install-machine.sh` and `bunkhoused enroll` do,
for teams that set up their machines with Ansible. The practical guide's section
"Ansible" says how the two fit together: Ansible for your machines, Bunkhouse for your
people.

It is a plain role in this repository, not published on Galaxy. Point Ansible at it
with `roles_path = <this repository>/packaging/ansible/roles`, or copy the directory.

## What it does

With `bunkhouse_state: present` (the default):

1. **Installs the package** when it is missing, or when `bunkhouse_version` names
   another version. It fetches the package, `bunkhouse-ARCH.deb` or, on the RHEL
   family, `bunkhouse-ARCH.rpm`, with `SHA256SUMS` and
   `SHA256SUMS.sig` from `bunkhouse_release_url` (the machine downloads them) or
   `bunkhouse_release_dir` (a directory on the controller), checks the signature of
   `SHA256SUMS` against the release key with `ssh-keygen -Y verify` and the package
   against `SHA256SUMS`, as `install-machine.sh` does, and installs it with apt or
   dnf. Anything that does not check is refused before apt or dnf sees it.
2. **Enrolls the machine** with `bunkhoused enroll`, with the kind as `-kind`, and
   prints the machine's entry for `bunkhouse machine accept`. The entry is also kept
   in the fact `ansible_local.bunkhouse.entry`.
3. **Records** the anchor, bundle, kind, name and tags it enrolled with in
   `/etc/ansible/facts.d/bunkhouse.fact`. On the next run, the same values change
   nothing. Other ones are refused with the reason and nothing is changed: a
   machine keeps its kind for life, its name and tags are its signed entry in
   `machines/enrolled.yaml`, and another organisation or bundle needs
   `bunkhouse_state: absent` first.

With `bunkhouse_state: absent`, it removes the package, which runs
`bunkhoused unenroll`: the machine is put back as it was, and homes stay. With
`bunkhouse_purge: true` it also removes `/var/lib/bunkhouse` and `/etc/bunkhouse`.

The role needs root on the machine (`become: true`).

## Variables

| Variable | Default | Meaning |
| :-- | :-- | :-- |
| `bunkhouse_state` | `present` | `present` or `absent` |
| `bunkhouse_release_url` | | an http(s) address of a release's files |
| `bunkhouse_release_dir` | | a directory on the controller with a release's files |
| `bunkhouse_allowed_signers` | the key in `packaging/release/keys/allowed_signers` | the release key, as lines of an allowed signers file |
| `bunkhouse_version` | | a version such as `1.0.0`; empty installs only a missing package |
| `bunkhouse_anchor` | | the organisation's anchor, as `bunkhouse machine add` prints it |
| `bunkhouse_bundle` | | where the bundle is, as `bunkhouse machine add` prints it |
| `bunkhouse_tags` | | 1 to 16 tags, `tag:dev` or `dev` |
| `bunkhouse_kind` | | `protected` or `delegated`: the kind of those tags |
| `bunkhouse_name` | the host name | the machine's name in `machines/enrolled.yaml` |
| `bunkhouse_enroll_wait` | `0` | how long enroll waits for a bundle that lists the machine |
| `bunkhouse_retag` | `false` | record new tags once they are signed in the policy |
| `bunkhouse_purge` | `false` | with `absent`, also remove Bunkhouse's own directories (rpm has no purge, so the role removes them itself) |

The first two take one or the other. While the Bunkhouse repository is private, a
release's files need a GitHub login to download: fetch them once on the controller with
`gh release download --repo bunkhouse-dev/bunkhouse --pattern 'SHA256SUMS*' --pattern
'bunkhouse-*.deb' --pattern 'bunkhouse-*.rpm' --dir dist/bunkhouse`, and give that
directory as `bunkhouse_release_dir`.

## Example

```yaml
# enroll.yml: ansible-playbook -i new-machines.ini enroll.yml
- hosts: new_gpu
  become: true
  roles:
    - role: bunkhouse_agent
      vars:
        bunkhouse_release_dir: dist/bunkhouse
        bunkhouse_anchor: bha1:...
        bunkhouse_bundle: github:example/policy-bundle
        bunkhouse_tags: [tag:gpu]
        bunkhouse_kind: protected
```

Then, for each machine, paste the entry it printed into `bunkhouse machine accept`.
With a bundle on GitHub, the first run stops once the machine has printed its entry,
because the repository does not let it read the bundle yet; accept the entry and run
the playbook again to finish.

To write each entry to a file on the controller instead, for
`bunkhouse machine accept --from FILE`:

```yaml
    - ansible.builtin.copy:
        content: "{{ ansible_local.bunkhouse.entry }}\n"
        dest: "entries/{{ inventory_hostname }}.yaml"
      delegate_to: localhost
      become: false
```

after `ansible.builtin.setup` has read the facts again.

The container test `packaging/install/container-test-ansible.sh` runs the role against
a Debian 13 machine, and a Rocky Linux 9 one: a tampered package refused, enroll, a second run that changes
nothing, other tags and another kind refused, and `absent`.
