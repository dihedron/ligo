# The server answers, sealed or not ("status" exits 2 when sealed). $1: bao
# or vault, $2: the lab CA.
if [ "$1" = vault ]; then
	VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=$2 vault status >/dev/null 2>&1 || [ $? -eq 2 ]
else
	BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=$2 bao status >/dev/null 2>&1 || [ $? -eq 2 ]
fi
