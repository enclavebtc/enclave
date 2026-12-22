# SNAPSHOT_FETCH for Phala: the other direction of snapshot-copy.sh. The gateway runs it when the
# enclave has no key and the disk has no snapshot (a new machine, a lost volume), with the path to
# write as $1. Exit 0: the newest snapshot is at $1. Exit 3: the repo can be read and holds none
# (a true first start). Anything else: the repo could not be asked, and the gateway does not start.
# The repo itself is asked first, because GitHub answers 404 both for "no such file" and for a
# token that may not read the repo: only the first may count as "holds none".
o="$1"; r="https://api.github.com/repos/$BACKUP_REPO"; h="Authorization: Bearer $BACKUP_TOKEN"; curl -sSf --max-time 60 -H "$h" "$r" > /dev/null || { echo "cannot read $BACKUP_REPO with BACKUP_TOKEN" >&2; exit 1; }; c=$(curl -sS --max-time 300 -o "$o.part" -w '%{http_code}' -H "$h" -H "Accept: application/vnd.github.raw" "$r/contents/$BACKUP_PATH") || exit 1; if [ "$c" = 200 ] && [ -s "$o.part" ]; then mv "$o.part" "$o"; exit 0; fi; rm -f "$o.part"; [ "$c" = 404 ] && exit 3; echo "the store answered HTTP $c" >&2; exit 1
