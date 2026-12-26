#!/bin/sh
# Pasang ASAS sebagai skill. Hanya menyalin berkas; tidak memasang dependency.
# Pemakaian: scripts/install.sh claude|codex|gemini [--project FOLDER] [--yes]
set -eu
NAME=ai-security-audit-skill
SRC=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TARGET=${1:-}
[ $# -gt 0 ] && shift
BASE=$HOME
YES=0
while [ $# -gt 0 ]; do
  case $1 in
    --project) [ $# -ge 2 ] || { echo "--project memerlukan folder" >&2; exit 2; }
               BASE=$(CDPATH= cd -- "$2" && pwd); shift 2 ;;
    --yes) YES=1; shift ;;
    *) echo "Pilihan tidak dikenal: $1" >&2; exit 2 ;;
  esac
done
case $TARGET in
  claude) DIR=.claude/skills ;;
  codex) DIR=.agents/skills ;;
  gemini) DIR=.gemini/skills ;;
  *) echo "Pemakaian: $0 claude|codex|gemini [--project FOLDER] [--yes]" >&2; exit 2 ;;
esac
DEST=$BASE/$DIR/$NAME
command -v python3 >/dev/null 2>&1 || echo "Peringatan: python3 tidak ditemukan. Skill memerlukan Python 3.9 atau lebih baru." >&2
echo "Sumber : $SRC"
echo "Tujuan : $DEST"
if [ -e "$DEST" ] && [ ! -f "$DEST/SKILL.md" ]; then
  echo "Tujuan sudah ada dan bukan skill ini. Dibatalkan." >&2; exit 1
fi
if [ "$YES" -ne 1 ]; then
  printf 'Lanjutkan? [y/N] '
  read -r JAWAB || JAWAB=n
  case $JAWAB in y|Y|ya|Ya) ;; *) echo "Dibatalkan."; exit 1 ;; esac
fi
mkdir -p "$DEST/scripts"
for ITEM in modules core rules config templates dashboard adapters; do
  rm -rf "${DEST:?}/$ITEM"
  cp -R "$SRC/$ITEM" "$DEST/$ITEM"
done
cp "$SRC/SKILL.md" "$SRC/LICENSE" "$DEST/"
cp "$SRC/scripts/audit.py" "$DEST/scripts/"
find "$DEST" -type d -name __pycache__ -prune -exec rm -rf {} +
echo "Terpasang. Buka sesi baru, lalu tulis: AUDIT SECURITY"
