# stalw.art ACME key converter

## Extract Account Key (RocksDB)
1. Go to `<STALWART_DIR>/data`
2. `strings ./* | grep -C 1 "account-key"`
3. `go run ./... <account-key>`