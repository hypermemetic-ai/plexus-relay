# Live prototype

Real programs on this machine: the relay (`check-service`, a debug-only stand-in for sign-in), the local relay, and a page that encrypts with the MLS endpoint as Wasm. Loopback only. Everything is deleted when it stops.

```sh
./check/run.sh              # once, to build (see check/README.md)
node prototype/run.mjs      # opens nothing: go to the address it prints
```

Waiting: under 160 ms no sign is drawn; a sign once drawn stays 420 ms; after 2.5 s the words say what is awaited, after 10 s what to do (a message says so after 5 s). "Line" adds 3 s in the page before a send. "Laptop" really stops and starts the local relay. The check sends 5 marks and one unencrypted message to a second destination; it does not repeat the non-member test of `check/`.
