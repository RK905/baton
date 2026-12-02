# @geeksdobyte/baton-cli

`baton`: create, share, receive and verify AI handoff packets. Part of [Baton](https://github.com/RK905/baton).

```bash
npm i -g @geeksdobyte/baton-cli
baton init --user you@example.com
baton create -t "Flaky test" -s "Race in cart fixture" --fact "Race in setup | file:tests/cart.ts:41" --next "Await cart.ready()"
baton send last --to file
baton receive ./hp_….baton.json
```

Run `baton --help` for all commands. License: MIT.
