#!/usr/bin/env bash
set -euo pipefail

# source <(curl -fsSL https://biesiada.pro/vast-get-ready02.sh)

export DEBIAN_FRONTEND=noninteractive

# --- system update ---
sudo apt-get update
sudo apt-get -y upgrade

# --- utilities ---
sudo apt-get -y install \
	bash-completion bc curl dos2unix htop links man mc \
	p7zip-full pigz pv rar unrar unzip vim wget zip zstd speedtest-cli pbzip2

# --- build toolchain ---
sudo apt-get -y install \
	autoconf automake build-essential cmake g++ gcc libtool make \
	lcov tox valgrind

# --- development libraries ---
sudo apt-get -y install \
	libcurl4-openssl-dev libdb-dev libldap2-dev libleveldb-dev \
	libpcre3-dev libsasl2-dev libssl-dev ldap-utils nlohmann-json3-dev

# --- OpenCL ---
sudo apt-get -y install ocl-icd-libopencl1 ocl-icd-opencl-dev opencl-headers
MULTIARCH="$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || echo x86_64-linux-gnu)"
if [ -e "/usr/lib/${MULTIARCH}/libOpenCL.so.1" ]; then
	sudo ln -sf "/usr/lib/${MULTIARCH}/libOpenCL.so.1" /usr/lib/libOpenCL.so
fi

# --- Python ---
sudo apt-get -y install python3 python3-dev python3-pip python3-setuptools

sudo apt-get -y autoremove

# --- Python packages ---
PIP_FLAGS=(--break-system-packages)

python3 -m pip install "${PIP_FLAGS[@]}" --upgrade pip setuptools wheel

#python3 -m pip install "${PIP_FLAGS[@]}" \
#	"cryptotools @ git+https://github.com/mcdallas/cryptotools.git@master" \
#	"python-hdwallet @ git+https://github.com/hdwallet-io/python-hdwallet.git"

python3 -m pip install "${PIP_FLAGS[@]}" \
	base58 bech32 bip32utils bip_utils bit bsddb3 coincurve==20.0.0 \
	ecdsa ecpy eth_keys lz4 mnemonic numpy p_tqdm pandas psutil \
	pycryptodome pyopenssl python-bitcoinlib requests scikit-learn \
	secp256k1 tensorflow tqdm web3

perm() { chmod -R +x *; }

>&2 printf '\a'
