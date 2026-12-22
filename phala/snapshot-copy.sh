# SNAPSHOT_COPY for Phala: puts the sealed snapshot ($1) into a private GitHub repo through the
# contents API, one commit per copy (the history keeps every older one). Only sh, curl, grep,
# base64 and tr: all in the image. Env: BACKUP_REPO (owner/name), BACKUP_PATH (file in the repo),
# BACKUP_TOKEN (fine-grained token, Contents read and write on that repo alone; encrypted env).
# The gateway runs it with only the newest snapshot and paces the uploads itself
# (SNAPSHOT_COPY_EVERY). The file's current sha is asked as an "object", which GitHub answers for
# files above 1 MB too. Both calls have a time limit: a stalled connection must not park the copy.
f="$1"; a="https://api.github.com/repos/$BACKUP_REPO/contents/$BACKUP_PATH"; h="Authorization: Bearer $BACKUP_TOKEN"; [ -s "$f" ] || { echo "the snapshot file is empty" >&2; exit 1; }; s=$(curl -sS --max-time 60 -H "$h" -H "Accept: application/vnd.github.object" "$a" | grep -o '"sha": *"[0-9a-f]*"' | head -1 | grep -o '[0-9a-f]\{40\}'); [ -z "$s" ] || s=",\"sha\":\"$s\""; printf '{"message":"snapshot","content":"%s"%s}' "$(base64 < "$f" | tr -d '\n')" "$s" | curl -sSf --max-time 180 -X PUT -H "$h" --data-binary @- "$a" > /dev/null
