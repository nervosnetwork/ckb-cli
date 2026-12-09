#!/bin/bash

set -eu

CKB_CLI_DIR="$(pwd)"
BRANCH="${1:-master}"

cp -f Cargo.lock test/Cargo.lock
rm -rf test/target && ln -snf ../target/ test/target

make prod
mkdir -p ../ckb-cli-integration
cd ../ckb-cli-integration

if [[ "$BRANCH" == v* ]]; then
    platform="$(uname -s)-$(uname -m)"
    case "$platform" in
        Darwin-arm64)  asset=aarch64-apple-darwin-portable.zip ;;
        Darwin-x86_64) asset=x86_64-apple-darwin-portable.zip ;;
        Linux-x86_64)  asset=x86_64-unknown-linux-gnu-portable.tar.gz ;;
        Linux-aarch64) asset=aarch64-unknown-linux-gnu.tar.gz ;;
        *) echo "No CKB release binary configured for $platform" >&2; exit 1 ;;
    esac
    archive="ckb_${BRANCH}_${asset}"
    package="ckb_${BRANCH}_${asset%%.*}"
    CKB_BIN="$(pwd)/$package/ckb"
    if [[ ! -x "$CKB_BIN" ]]; then
        (
            tmp_dir=$(mktemp -d "./.ckb-download.XXXXXX")
            trap 'rm -rf "$tmp_dir"' EXIT
            curl -fL --retry 3 "https://github.com/nervosnetwork/ckb/releases/download/$BRANCH/$archive" -o "$tmp_dir/$archive"
            if [[ "$archive" == *.zip ]]; then
                unzip -q "$tmp_dir/$archive" "$package/ckb" -d "$tmp_dir"
            else
                tar -xzf "$tmp_dir/$archive" -C "$tmp_dir" "$package/ckb"
            fi
            mkdir -p "$package"
            mv "$tmp_dir/$package/ckb" "$CKB_BIN"
        )
    fi
else
    if [ -d "ckb" ]; then
        cd ckb
        echo ">> checkout branch ${BRANCH}"
        git checkout ${BRANCH}
        git pull
    else
        echo ">> clone branch ${BRANCH}"
        git clone --depth 1 --branch ${BRANCH} https://github.com/nervosnetwork/ckb.git
        cd ckb
    fi

    rm -rf target && ln -snf ${CKB_CLI_DIR}/target target
    # make prod_portable
    echo "building portable ckb"
    CKB_BIN="$(pwd)/target/prod/ckb"
    if [ ! -f $CKB_BIN ]; then
        make prod_portable
    fi
fi

cd $CKB_CLI_DIR

# Build keystore_no_password plugin
cd plugin-protocol && cargo build --locked --example keystore_no_password && cd ..

rm -rf test/target && ln -snf "${CKB_CLI_DIR}/target" test/target
export RUST_LOG=ckb_cli=info,cli_test=info

cd test && cargo run -- \
                 --ckb-bin "${CKB_BIN}" \
                 --cli-bin "${CKB_CLI_DIR}/target/release/ckb-cli" \
                 --keystore-plugin "${CKB_CLI_DIR}/target/debug/examples/keystore_no_password" \
                 "${@:2}"
