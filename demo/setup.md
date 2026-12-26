# Set up two hubs, link them, add a bot

Two hubs, linked, with one bot and one admin, from binaries already built from GitHub main. **Hub-managed bots are the recommended setup.**

![Set up two hubs, link them, add a bot (recording)](setup.svg)

The same steps as screenshots:

## Starting point

Both trees are already built. Each README's Quick reference has the build commands. The commands are the same for C and Rust; only the binary paths differ (see the table on the [index](README.md)).

```
ls irchub/bin/irchub irchub/bin/keygen ircbot/ircbot
```

![Starting point](setup-00.svg)

## 1. The admin makes a keypair (IRC key + SSH key) on their own machine

Each admin makes their own keypair on their own machine. `keygen` writes the IRC key (`.private.b64`, for the IRC scripts), the SSH key (`_ed25519`, for the hub console) and their public halves. A passphrase is optional but recommended. Only the `.public.b64` is ever given to a hub.

```
mkdir admin && cp irchub/bin/keygen admin/ && cd admin
./keygen admin
cd ..
```

![The admin makes a keypair (IRC key + SSH key) on their own machine](setup-01.svg)

## 2. Hub1: setup wizard, password file for unattended start, start it

`-setup` asks for the port, bind address, name, config password and the first admin (their `.public.b64` and a usermask). It makes the hub's own keypair, which never leaves the encrypted config. `-p` writes a machine-bound password file so the hub can start unattended. `./irchub` daemonizes.

```
mkdir hub1 && cp irchub/bin/irchub hub1/ && cd hub1
./irchub -setup
./irchub -p
./irchub
cd ..
```

![Hub1: setup wizard, password file for unattended start, start it](setup-02.svg)

## 3. Hub2 joins hub1's network: hub1's -id has what its setup asks for

A second hub joins the network of the first. Answer `n` to *first hub of a new network* and give the network id, address, uuid and public key of a hub already on it (its `./irchub -id`). It asks for no admin: admins, users, channels and bots come from the network on the first link. Start it once the other hub knows it (step 7).

```
hub1/irchub -id
mkdir hub2 && cp irchub/bin/irchub hub2/ && cd hub2
./irchub -setup
./irchub -p
cd ..
```

![Hub2 joins hub1's network: hub1's -id has what its setup asks for](setup-03.svg)

## 4. Print each hub's identity: uuid, key and ready 'hub add' / '+hub' lines

`-id` prints what others need: the `hub add` line for other hubs, and the `+hub` address and key for bots.

```
hub2/irchub -id
hub1/irchub -id
```

![Print each hub's identity: uuid, key and ready 'hub add' / '+hub' lines](setup-04.svg)

## 5. Bot1: setup wizard (hub-managed, both hubs), password file

Hub-managed mode: the bot only needs each hub's address and public key, and gets admins, opers and channels from the hub. The wizard prints the bot's UUID and public key for `bot add`.

```
mkdir bot1 && cp ircbot/ircbot bot1/ && cd bot1
./ircbot -setup
./ircbot -p
cd ..
```

![Bot1: setup wizard (hub-managed, both hubs), password file](setup-05.svg)

## 6. On hub1's console: link hub2, add the IRC server, register bot1, add a channel

Log in to hub1's console (the [console walkthrough](console.md) covers login), then link hub2, add the IRC server to the hub's server pool (hub-managed bots take their servers from it), register bot1 and add a channel. Every bot joins it.

```
ssh -i admin/20261226130241_admin_ed25519 -o IdentitiesOnly=yes -p 8001 admin@127.0.0.1
> hub add 127.0.0.1 8002 ea7ccbb0-9887-4464-b169-7ea5464cd323 hub2 SxU5Va6vBkta9fgS2yhuuhCyldefPhbWP24CHDCm5qDxqI+mZyuf66QErVknDUR7+1EWy3kaiS8ccITzCa2KTQ==
> bot add bot1 596a8e4b-72ae-4a32-9fa3-d65d15d78e99 LdIX9tl/aD5TNFHc7PXEk+SeMcd5FZpyYU9JIS1AZKVoDePDeWTnDCGV5cTqAYOMwx2oZktuaDA80Og4dCvlCw==
> server add 127.0.0.1:16667
> channel add #demo
> quit
```

![On hub1's console: link hub2, add the IRC server, register bot1, add a channel](setup-06.svg)

## 7. Start hub2 and bot1, now that hub1 knows them; bot tree shows the mesh

Register first, then start: three failed logins block an address for five minutes, and on one machine that is your own. The link can take up to two minutes. `bot tree` then shows both hubs and bot1.

```
cd hub2 && ./irchub && cd ..
cd bot1 && ./ircbot && cd ..
ssh -i admin/20261226130241_admin_ed25519 -o IdentitiesOnly=yes -p 8001 admin@127.0.0.1
> bot tree
> quit
```

![Start hub2 and bot1, now that hub1 knows them; bot tree shows the mesh](setup-07.svg)

## 8. Hub2 has the admin, the bot and the channel from the network

hub2 took the admins, bots and channels from the network, so the same admin logs in there and finds #demo.

```
ssh -i admin/20261226130241_admin_ed25519 -o IdentitiesOnly=yes -p 8002 admin@127.0.0.1
> channel show #demo
> quit
```

![Hub2 has the admin, the bot and the channel from the network](setup-08.svg)

[all walkthroughs](README.md) · [The hub console over SSH](console.md) →
