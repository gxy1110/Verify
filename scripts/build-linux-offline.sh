#!/usr/bin/env bash
set -euo pipefail

# OFFOTP-V1 Linux (amd64 / arm64) 离线自包含产物构建脚本
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)  ARCH_LABEL="amd64" ;;
  aarch64) ARCH_LABEL="arm64" ;;
  *)       ARCH_LABEL="$ARCH" ;;
esac

GRADLE="./gradlew"
if [ ! -x "$GRADLE" ]; then
  GRADLE="gradle"
fi

echo "==> 1. 运行核心与验证方测试..."
"$GRADLE" :core:test :verifier-cli:test :client-core:test :desktop-app:test --console=plain

echo "==> 2. 构建验证方离线 CLI..."
"$GRADLE" :verifier-cli:fatJar --console=plain

echo "==> 3. 构建 Linux $ARCH_LABEL 桌面自包含镜像 (.tar.gz & .deb)..."
"$GRADLE" :desktop-app:createDistributable :desktop-app:packageDeb --console=plain

DIST_DIR="$ROOT_DIR/dist/linux-$ARCH_LABEL"
mkdir -p "$DIST_DIR"

cp "$ROOT_DIR"/verifier/cli/build/libs/otp-verify*all.jar "$DIST_DIR/otp-verify.jar"
cat <<'EOF' > "$DIST_DIR/otp-verify"
#!/usr/bin/env bash
exec java -jar "$(dirname "$0")/otp-verify.jar" "$@"
EOF
chmod +x "$DIST_DIR/otp-verify"

APP_IMG="$ROOT_DIR/clients/desktop-app/build/compose/binaries/main/app/OFFOTP-Authenticator"
if [ -d "$APP_IMG" ]; then
  tar -czf "$DIST_DIR/OFFOTP-Authenticator-linux-$ARCH_LABEL-portable.tar.gz" -C "$APP_IMG" .
fi

DEB_FILE="$(find "$ROOT_DIR/clients/desktop-app/build/compose/binaries/main/deb" -name '*.deb' 2>/dev/null | head -n 1 || true)"
if [ -n "$DEB_FILE" ]; then
  cp "$DEB_FILE" "$DIST_DIR/offotp-authenticator-linux-$ARCH_LABEL.deb"
fi

test -s "$DIST_DIR/OFFOTP-Authenticator-linux-$ARCH_LABEL-portable.tar.gz"
test -s "$DIST_DIR/offotp-authenticator-linux-$ARCH_LABEL.deb"
(cd "$DIST_DIR" && sha256sum * > SHA256SUMS.txt)
echo "Linux $ARCH_LABEL 离线产物已生成于: $DIST_DIR"
cat "$DIST_DIR/SHA256SUMS.txt"
