
When testing or using a local version of ckb-cli, do not read from or write to the local ~/.ckb-cli folder.
Instead, create a new config folder.


## E2E Tests
Unless explicitly requested, do not run e2e tests. E2E tests use ckb-cli to connect to a real devnet node and perform operations to
verify behavior. All commands can be placed in a shell script; when the script exits with zero, the test succeeds. For additional
verification, the script should check the status of transactions, cells, and other relevant items during testing.

The default devnet is at http://127.0.0.1:8114. Users may provide a different one. Before starting tests, check that the port is
working. If it is not, stop and prompt the user to start the node (ckb run, ckb miner). Don't invoke ckb node implicitly.

Local devnet has following assets for testing:

| Cell | Private Key | Lock Arg | Capacity |
|------|-------------|----------|----------|
| #1 | `0xd00c06bfd800d27397002dca6fb0993d5ba6399b4238b2f29ee9deb97593d2bc` | `0xc8328aabcd9b9e8e64fbc566c4385c3bdeb219d7` | 20,000,000,000 CKB |
| #2 | `0x63d86723e08f0f813a36ce6aa123bb2289d90680ae1e99d4de8cdb334553f24d` | `0x470dcdc5e44064909650113a274b3b36aecb6dc7` | 5,198,735,037 CKB |

Import them:

```sh
echo 0xd00c06bfd800d27397002dca6fb0993d5ba6399b4238b2f29ee9deb97593d2bc > pk1
echo 0x63d86723e08f0f813a36ce6aa123bb2289d90680ae1e99d4de8cdb334553f24d > pk2
./ckb-cli account import --privkey-path pk1
./ckb-cli account import --privkey-path pk2
```
