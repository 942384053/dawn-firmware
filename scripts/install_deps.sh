#!/usr/bin/env bash
# Idempotent dependency & firmware decryption toolchain installer for Ubuntu/WSL.
# Installs:
#   1. System extraction/compression/build packages via apt
#   2. Isolated Python virtual environment (.venv) with unblob, jefferson,
#      ubi-reader, crypto/ELF libraries, FastAPI/Uvicorn, hiktools, zcu
#   3. Compiled native tools in tools/bin/:
#        - onekey-sec/sasquatch (sasquatch + sasquatch-v4be)
#        - openwrt/firmware-utils (buffalo-enc, buffalo-tag, tplink-safeloader,
#          mktplinkfw, mktplinkfw2, asustrx, otrx, trx, mkchkimg, zytrx,
#          zyimage, dlink-sge-image, mkdlinkfw)
#        - 0xricksanchez/dlink-decrypt (dlink-imgdecrypt)
#   4. Open-source vendor decryptor repositories in tools/src/
#   5. Smoke-tests everything and writes tools/tool_inventory.json
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="$REPO_ROOT/.venv"
TOOLS_SRC="$REPO_ROOT/tools/src"
TOOLS_BUILD="$REPO_ROOT/tools/build"
TOOLS_BIN="$REPO_ROOT/tools/bin"

SKIP_APT="${SKIP_APT:-0}"
SUDO_CMD=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO_CMD="sudo"
fi

log() {
  printf "\n[install_deps] %s\n" "$*"
}

mkdir -p "$TOOLS_SRC" "$TOOLS_BUILD" "$TOOLS_BIN"

# ---------------------------------------------------------------------------
# 1. System Packages (apt)
# ---------------------------------------------------------------------------
if [ "$SKIP_APT" != "1" ] && command -v apt-get >/dev/null 2>&1; then
  log "Installing system extraction & build packages via apt..."
  HOST_ARCH="$(dpkg --print-architecture)"
  $SUDO_CMD apt-get -o APT::Architectures="$HOST_ARCH" update -qq || true
  $SUDO_CMD env DEBIAN_FRONTEND=noninteractive apt-get -o APT::Architectures="$HOST_ARCH" install -y --no-install-recommends \
    python3 python3-venv python3-dev python3-pip \
    build-essential gcc g++ make cmake autoconf automake libtool pkg-config git curl \
    binwalk squashfs-tools mtd-utils u-boot-tools device-tree-compiler \
    7zip lz4 zstd lzip lziprecover lzop cabextract unar erofs-utils f2fs-tools \
    android-sdk-libsparse-utils lhasa unrar-free cramfsswap sleuthkit parted gdisk partclone \
    e2fsprogs file binutils cpio openssl gzip bzip2 xz-utils tar unzip \
    zlib1g-dev liblzma-dev liblzo2-dev liblz4-dev libzstd-dev libssl-dev \
    libmagic1 libmagic-dev libffi-dev libbz2-dev libsodium23
else
  log "Skipping apt step (SKIP_APT=$SKIP_APT)"
fi

# ---------------------------------------------------------------------------
# 2. Python Virtual Environment (.venv)
# ---------------------------------------------------------------------------
log "Setting up Python virtual environment at $VENV_DIR..."
if [ ! -x "$VENV_DIR/bin/python" ]; then
  if command -v uv >/dev/null 2>&1; then
    uv venv --python python3 "$VENV_DIR"
  else
    python3 -m venv "$VENV_DIR"
  fi
fi

pip_install() {
  if command -v uv >/dev/null 2>&1; then
    uv pip install --python "$VENV_DIR/bin/python" "$@"
  else
    "$VENV_DIR/bin/pip" install --upgrade "$@"
  fi
}

log "Installing Python extraction, crypto, and backend packages..."
pip_install \
  unblob \
  jefferson \
  ubi-reader \
  cryptography \
  pycryptodome \
  pyelftools \
  python-magic \
  pyzipper \
  lz4 \
  zstandard \
  python-lzo \
  pefile \
  patool \
  numpy \
  msgpack \
  pysodium \
  capstone \
  kaitaistruct \
  hexdump \
  docker \
  requests \
  fastapi \
  "uvicorn[standard]" \
  python-multipart \
  sse-starlette \
  aiofiles \
  httpx \
  pytest

# ---------------------------------------------------------------------------
# 3. Clone Open-Source Vendor Decryptor & Extractor Repositories
# ---------------------------------------------------------------------------
clone_repo() {
  local name="$1"
  local url="$2"
  if [ -d "$TOOLS_SRC/$name/.git" ]; then
    echo "  [cached] $name"
  else
    echo "  [clone]  $name <- $url"
    GIT_TERMINAL_PROMPT=0 git clone --depth 1 -q "$url" "$TOOLS_SRC/$name" || \
      echo "  [warn]   Failed to clone $name ($url)"
  fi
}

log "Fetching open-source extractor & vendor decryptor repos into tools/src/..."
clone_repo "sasquatch"               "https://github.com/onekey-sec/sasquatch.git"
clone_repo "firmware-utils"          "https://github.com/openwrt/firmware-utils.git"
clone_repo "dlink-decrypt"           "https://github.com/0xricksanchez/dlink-decrypt.git"
clone_repo "draytools"               "https://github.com/gckrol/draytools.git"
clone_repo "draytek-arsenal"         "https://github.com/infobyte/draytek-arsenal.git"
clone_repo "hiktools"                "https://github.com/MatrixEditor/hiktools.git"
clone_repo "Dahua-Firmware-Mod-Kit"  "https://github.com/BotoX/Dahua-Firmware-Mod-Kit.git"
clone_repo "zte-config-utility"      "https://github.com/mkst/zte-config-utility.git"
clone_repo "tpconf_bin_xml"          "https://github.com/sta-c0000/tpconf_bin_xml.git"
clone_repo "UniTEABag"               "https://github.com/Bin4ry/UniTEABag.git"
clone_repo "qnap_fwdec"              "https://github.com/Bonstra/qnap_fwdec.git"
clone_repo "synodecrypt"             "https://github.com/synacktiv/synodecrypt.git"
clone_repo "zyxel_password_decrypter" "https://github.com/inode-/zyxel_password_decrypter.git"
clone_repo "forticrack_v8"           "https://github.com/hacefresko/forticrack_v8.git"

# Sparse checkout DJI Python scripts only (avoids multi-hundred-MB test blobs)
if [ ! -d "$TOOLS_SRC/dji-firmware-tools/.git" ]; then
  echo "  [clone]  dji-firmware-tools (sparse)"
  GIT_TERMINAL_PROMPT=0 git clone --depth 1 --filter=blob:none --sparse -q \
    "https://github.com/o-gs/dji-firmware-tools.git" "$TOOLS_SRC/dji-firmware-tools" && \
    (cd "$TOOLS_SRC/dji-firmware-tools" && git sparse-checkout set --no-cone '/*.py' '/requirements.txt') || \
    echo "  [warn]   Failed to sparse-clone dji-firmware-tools"
else
  echo "  [cached] dji-firmware-tools"
fi

# Install Python vendor packages from cloned sources (idempotent)
if [ -d "$TOOLS_SRC/zte-config-utility" ] && ! "$VENV_DIR/bin/python" -c "import zcu" >/dev/null 2>&1; then
  pip_install "$TOOLS_SRC/zte-config-utility"
fi
if [ -d "$TOOLS_SRC/hiktools" ] && ! "$VENV_DIR/bin/python" -c "import hiktools" >/dev/null 2>&1; then
  pip_install "$TOOLS_SRC/hiktools"
fi
if [ -d "$TOOLS_SRC/draytek-arsenal/draytek_arsenal" ] && ! "$VENV_DIR/bin/python" -c "import draytek_arsenal" >/dev/null 2>&1; then
  pip_install "$TOOLS_SRC/draytek-arsenal/draytek_arsenal"
fi

# ---------------------------------------------------------------------------
# 4. Compile Native Binaries into tools/bin/ and symlink into .venv/bin/
# ---------------------------------------------------------------------------
if [ -d "$TOOLS_SRC/sasquatch/squashfs-tools" ]; then
  if [ ! -x "$TOOLS_BIN/sasquatch" ] || [ ! -x "$TOOLS_BIN/sasquatch-v4be" ]; then
    log "Building sasquatch & sasquatch-v4be..."
    (
      cd "$TOOLS_SRC/sasquatch/squashfs-tools"
      make clean >/dev/null 2>&1 || true
      make -j"$(nproc)" GZIP_SUPPORT=1 XZ_SUPPORT=1 ZSTD_SUPPORT=1 LZ4_SUPPORT=1 LZMA_SUPPORT=1 LZO_SUPPORT=1
      cp sasquatch "$TOOLS_BIN/sasquatch"
      make clean >/dev/null 2>&1 || true
      make -j"$(nproc)" EXTRA_CFLAGS="-DFIX_BE" GZIP_SUPPORT=1 XZ_SUPPORT=1 ZSTD_SUPPORT=1 LZ4_SUPPORT=1 LZMA_SUPPORT=1 LZO_SUPPORT=1
      cp sasquatch "$TOOLS_BIN/sasquatch-v4be"
    )
  fi
  ln -sf "$TOOLS_BIN/sasquatch" "$VENV_DIR/bin/sasquatch"
  ln -sf "$TOOLS_BIN/sasquatch-v4be" "$VENV_DIR/bin/sasquatch-v4be"
fi

if [ -d "$TOOLS_SRC/firmware-utils" ]; then
  FW_TARGETS=(buffalo-enc buffalo-tag tplink-safeloader mktplinkfw mktplinkfw2 asustrx otrx trx mkchkimg zytrx zyimage dlink-sge-image mkdlinkfw)
  NEED_FW_BUILD=0
  for t in "${FW_TARGETS[@]}"; do
    [ -x "$TOOLS_BIN/$t" ] || NEED_FW_BUILD=1
  done
  if [ "$NEED_FW_BUILD" -eq 1 ]; then
    log "Building OpenWrt firmware-utils targets..."
    mkdir -p "$TOOLS_BUILD/firmware-utils"
    (
      cd "$TOOLS_BUILD/firmware-utils"
      cmake "$TOOLS_SRC/firmware-utils" >/dev/null
      make -j"$(nproc)" "${FW_TARGETS[@]}"
      for t in "${FW_TARGETS[@]}"; do
        if [ -f "$t" ]; then
          cp "$t" "$TOOLS_BIN/$t"
        fi
      done
    )
  fi
  for t in "${FW_TARGETS[@]}"; do
    [ -x "$TOOLS_BIN/$t" ] && ln -sf "$TOOLS_BIN/$t" "$VENV_DIR/bin/$t"
  done
fi

if [ -f "$TOOLS_SRC/dlink-decrypt/src/imgdecrypt.c" ] && [ ! -x "$TOOLS_BIN/dlink-imgdecrypt" ]; then
  log "Building dlink-imgdecrypt..."
  gcc -O2 "$TOOLS_SRC/dlink-decrypt/src/imgdecrypt.c" -o "$TOOLS_BIN/dlink-imgdecrypt" -lcrypto || \
    echo "  [warn] dlink-imgdecrypt compile failed (Python dlink_decrypt.py remains available)"
fi
[ -x "$TOOLS_BIN/dlink-imgdecrypt" ] && ln -sf "$TOOLS_BIN/dlink-imgdecrypt" "$VENV_DIR/bin/dlink-imgdecrypt"

# Ensure wrapper scripts are executable and expose uniform aliases in tools/bin & .venv/bin
chmod +x "$REPO_ROOT/tools/"*.py "$SCRIPT_DIR/install_deps.sh"
ln -sf "$REPO_ROOT/tools/dlink_decrypt.py"          "$TOOLS_BIN/dlink-decrypt"
ln -sf "$REPO_ROOT/tools/buffalo_decrypt.py"        "$TOOLS_BIN/buffalo-decrypt"
ln -sf "$REPO_ROOT/tools/draytek_decrypt.py"        "$TOOLS_BIN/draytools"
ln -sf "$REPO_ROOT/tools/hikvision_decrypt.py"      "$TOOLS_BIN/hikpack"
ln -sf "$REPO_ROOT/tools/qnap_decrypt.py"           "$TOOLS_BIN/qnap-qts-fw-cryptor"
ln -sf "$REPO_ROOT/tools/unitree_decrypt.py"        "$TOOLS_BIN/UniTEABag"
ln -sf "$REPO_ROOT/tools/zte_config_decrypt.py"     "$TOOLS_BIN/zcu-decode"
ln -sf "$REPO_ROOT/tools/dahua_unpack.py"           "$TOOLS_BIN/dahua-unpack"
ln -sf "$REPO_ROOT/tools/tplink_config_decrypt.py"  "$TOOLS_BIN/tplink-config-decrypt"
[ -f "$TOOLS_SRC/dji-firmware-tools/dji_imah_fwsig.py" ] && chmod +x "$TOOLS_SRC/dji-firmware-tools/dji_imah_fwsig.py" && ln -sf "$TOOLS_SRC/dji-firmware-tools/dji_imah_fwsig.py" "$TOOLS_BIN/dji_imah_fwsig.py"
[ -f "$TOOLS_SRC/forticrack_v8/forticrack_v8.py" ] && chmod +x "$TOOLS_SRC/forticrack_v8/forticrack_v8.py" && ln -sf "$TOOLS_SRC/forticrack_v8/forticrack_v8.py" "$TOOLS_BIN/forticrack"
for alias_bin in dlink-decrypt buffalo-decrypt draytools hikpack qnap-qts-fw-cryptor UniTEABag zcu-decode dahua-unpack tplink-config-decrypt dji_imah_fwsig.py forticrack; do
  [ -e "$TOOLS_BIN/$alias_bin" ] && ln -sf "$TOOLS_BIN/$alias_bin" "$VENV_DIR/bin/$alias_bin"
done

# ---------------------------------------------------------------------------
# 5. Smoke-test & Regenerate tools/tool_inventory.json
# ---------------------------------------------------------------------------
log "Running toolchain smoke tests and generating tools/tool_inventory.json..."
PATH="$VENV_DIR/bin:$TOOLS_BIN:$PATH" "$VENV_DIR/bin/python" "$REPO_ROOT/tools/tool_audit.py"
log "Done! Activate environment with: source $VENV_DIR/bin/activate"
