# Node pair and discovery

**Date:** 2026-12-01  
**Status:** slices 1, 2, 3, and 4 are in the tree. The node forwards chat while the agent is up. One confirm stores a dial token on both sides. Grants stay off. §11 is the access redesign. Mesh groups are deferred. The pair file is version 4. Each capability is `rules`. A version 3 file is refused. While the node is up, a grant, a revoke, and a confirm are applied by that process.  
**Reads with:** [tanit-mesh.md](tanit-mesh.md) (the pair row and the grants), [llm-server.md](../../llm.cpp/docs/llm-server.md) (the agent routes), [overview-android.md](../../../docs/android/overview-android.md) (Discover, Scan, and a typed URL).

A device is not an endpoint. A pairing is not a connection. A service is not a listener.

The LLM process stays the implementation of chat, tools, models, and consent. Paired devices do not dial it. They dial `node serve`, and that node forwards an agent request only while the agent is up. MCP stays `_tanit-mcp._tcp` on its own port. `encryption.cpp` stays unlinked. No rendezvous service is required for the first ship.

Making the agent the advertiser whenever it is running, and the node the advertiser otherwise, is the wrong fix. The address a phone already uses for files and audio would change because a chat process started. Pairings, transfers, and audio stay on the node across that start and stop.

## 1. Today: two ports

`--port` is the HTTP port on this computer. `--lan` keeps that socket on loopback and opens a TLS proxy on the network. `--lan-port` is that TLS port. The phone, the pairing code, and `_tanit._tcp` all use it. A phone never dials `--port`.

When `--lan-port` is omitted, the TLS port is the HTTP port plus one (`desktop.cpp`). Those two numbers have no other relationship. A firewall rule for one of them does not cover the other.

| Process | HTTP | TLS the phone dials | What it serves |
|---|---|---|---|
| `llm agent --serve` | 8090 | 8091, because the tray row has `--lan` and no `--lan-port` | Chat, tools, models, consent, and the agent routes. The pairing code prefers this process |
| `node serve` | 8092 | 8093, written as `--lan-port` | Files, and audio and video when the binary has capture. The tray removes `--pair` from this row |

Settings can edit the agent's HTTP host, HTTP port, LAN checkbox, serve key, and scopes (`settings_services.cpp`). Saving that form rebuilds the agent argument list from the fields on screen and drops a `--lan-port` that was typed into `services.json`. The node's TLS address is not on the form. Configured values and the port that actually bound are the same string.

The live tray file follows that split: the agent is off, the node starts on 8092/8093, and a hand-started `node serve --host 0.0.0.0 --port 8092 --lan-port 8093` is a second process on the same ports. A hop one process did not write is **400**. A bearer the other process does not hold is **401**. A live listener whose IPC label already ends in that port makes the new process exit with `already served by` ([tanit-mesh.md](tanit-mesh.md) §11). The lock is the port, so a second listener on another port for the same profile is a second identity with its own grants.

## 2. Today

### One name, two advertisements

Both processes register `_tanit._tcp` under the computer name, with TXT `txtvers`, `v`, `fp`, `name`, and `role=computer`. No secret. Android keeps one resolved host per service name. After a hit, `GET /v1/lan/info` lists every up IPv4 adapter (up to eight: `192.168.x`, `10.x`, `172.16–31.x`, then the rest, including a Tailscale `100.x`). Link-local is dropped when a real address exists. The phone then stores `https://<each address>:<tls port>` as its own row, keyed by the URL (`LanEndpointBook.mergeHits`, `siblingTargets`). The same certificate becomes three entries, one per subnet. Hyper-V, WSL, and a second Ethernet are in that list.

### Discover is not a pair

| Action | What it writes |
|---|---|
| Phone **Discover**, then **Use** | `https://host:<tls port>` and the pin, as the chat server. A debug build also stores the serve key `test`. No pair row |
| Phone **Scan** of a computer code | A `tn1_` token, `pair_id`, and the chat server pointed at the port inside the code. "Connected to …" |
| Phone **Code** | This phone's own ticket. The scanner gets a folder grant that starts empty. "Paired with …" |

The code is issued by IPC. When the agent and the node are both up, the ticket is the agent's, so the code says **8091** while Discover may have saved **8093**. The node row does not pass `--pair`. Desktop **Devices → Discover** prints `host:port` and does not connect. **Add** opens the same code.

The serve key is what a web client sends. A pair token is what a device sends. **Use** stores the first. **Scan** stores the second. `test` works only on the process started with `--serve-api-key test`. The tray node has no serve key, so a discovered 8093 answers **401**. A token from the agent does not make 8093 a chat server.

One computer can also become three pair rows. The scan stores the desktop device id from `identity.json`. `ensurePeer` stores `sha256(pin)` truncated to 16 hex, or `sha256(url)` when the pin is empty (`PhoneVfs.desktop`). An older scan with no `host_id` stored the first 16 hex of the pin. The URL and the certificate are not a device id, and the list treats them as one.

### Phone to phone

**Pairing** has Code, Scan, and Paired computers. The phone that shows the code is the listener. `POST /v1/lan/pair` answers `role=phone` and one `tn1_` token. The scanner stores one dial and does not switch chat. Grants start off. The listener serves folders. It does not serve completions.

The phone advertises the same `_tanit._tcp` type with `role=phone` (`LanAdvertise`). Discover hides **Use** on that row. Paired computers drops `role=phone`. A confirm that includes the scanner's listen address and a return token stores a dial token on both sides. A scanner that omits those fields is still one direction. The folder announcement (`/v1/lan/phone-vfs`) stays. [tanit-mesh.md](tanit-mesh.md) §6 is the grant model: both tokens exist after confirm, and every grant still starts off.

### Tailscale

mDNS stops at the local link. A guest network, a VLAN, and a tailnet are the same case for multicast. Tailscale authenticates the tailnet node. It does not authenticate the pin or the token ([tanit-mesh.md](tanit-mesh.md) §1). MagicDNS is a hostname. It does not carry the port this listener bound.

| Address | How the phone treats it today |
|---|---|
| `100.64.0.0/10` | Another address from `/v1/lan/info`, stored as its own row, pinned to the desktop key |
| `https://<host>.<tailnet>.ts.net` with no port | Tried on 8091, then 443. 443 is Tailscale Serve, where this listener is not bound |
| A real Tailscale Serve certificate | System trust. Editing the URL clears the stored LAN pin |
| Tailscale Funnel | Public. This server does not go there |

## 3. Model

Five rules.

1. One installation has one device id. It survives a restart, an address change, and a port change.
2. One pairing is that id, plus the grants each owner turns on. It does not contain an IP address or a port.
3. One public listener, `node serve`. Its TLS port is whatever it bound. Peers learn that port. They do not reconstruct it.
4. The agent, files, and audio start and stop on their own. The listener stays up.
5. A paired device reconnects by itself. Discovery fills routes. It does not create a pair and it does not install a serve key.

### 3.1 One public listener

`node serve` is the address on the network. The agent process keeps its own lifecycle, model load, tools, and consent. The node reaches it on loopback when the manifest says the agent is available.

| Request | Who answers the phone | Where the work runs |
|---|---|---|
| `/health` | Node | Node |
| `/v1/lan/*` | Node | Pairing and discovery |
| `/v1/vfs/*` | Node | VFS |
| `/v1/audio/*`, `/v1/video/*` | Node | Audio and video, when that capture is compiled in |
| `/v1/chat/completions`, `/v1/models`, the agent tool routes | Node | Agent process, and only while it is up |
| MCP | The existing MCP listener | Unchanged, `_tanit-mcp._tcp` |

Stopping the agent leaves the node discoverable. Files and audio keep the same URL, the same token, and the same grants. Chat is absent from the manifest. Starting the agent adds that service. It does not advertise a second computer and it does not move the port.

The forwarder is a small explicit adapter for those agent routes (`node_agent_forward.cpp`). It keeps the pair grant, the consent exchange, and streaming. It does not forward an arbitrary path, a client-supplied URL, or the client's `X-Tanit-Lan-Hop`. The one-scan handshake in section 6 is in the tree.

The serve key stays the credential for a client that has not paired: a script, a browser, a typed URL. A paired device sends its token. Discovery never writes `test`.

### 3.2 The bound port

`lan_port = http_port + 1` goes away. The loopback HTTP port and the public TLS port are chosen separately. The listener binds, reads the port the socket received, and only then builds a pairing code, an mDNS record, or a runtime file. A check that a port "looks free," followed by a later bind, is a race.

| Policy | Behavior | Who it is for |
|---|---|---|
| `auto` | Last port that served this profile, then 8093, then a configured fallback range, then port 0 when that profile allows it | Default |
| `fixed` | The configured port, or the process exits and says which port is taken | Advanced |
| `range` | First successful bind inside the configured range | A managed network |
| `ephemeral` | The OS picks the port | A test or a short-lived node |

`auto` is the one the first ship has to get right. The other three are the same bind path with a different candidate list.

```text
requested_port    what the profile asked for
bound_port        what the socket received
endpoints         the addresses published for that bound port
listening         bind has succeeded
```

Every dial reads `bound_port` and the published endpoints. Nothing adds one to the HTTP port and hopes.

Under `auto`, a move from 8093 to another port is a route update. The device id and the token stay. A `fixed` profile fails in the open instead of sliding to another port a firewall does not allow.

### 3.3 Discovery

The service type stays `_tanit._tcp`. The SRV record carries the hostname and the port that bound. TXT is a hint. A client verifies the certificate and the pair before it sends a token or a serve key. An advertisement that repeats a known device id does not replace the stored pin.

```text
Instance:  Living Room Computer
Type:      _tanit._tcp
Host:      desktop.local
Port:      <bound TLS port>

TXT:
    v=2
    id=<installation id, 16 hex, the id already in identity.json>
    role=computer | phone
    fp=<spki sha-256 of this listener>
    pair=1 | 0
```

`v=1` records still resolve during the move. They have no `id`. The client treats them as an address to verify, not as a device it already knows. `caps` is not advertised. The service list is the authenticated manifest in §3.5.

When the bound port changes, the peer keeps the row and replaces the route:

```text
Living Room Computer
id 7b31…          paired
route was  192.168.1.20:8093
route is   192.168.1.20:8097
token unchanged
```

`pair` tells the list whether a code can be entered. The manifest in §3.5 is what the client believes after the pin check.

While both public listeners still exist, each advertisement names the same installation id. The client merges them into one device. Hiding one record because the other process is alive is the failure mode §3.1 is here to remove. After the agent sits behind the node, only the node advertises `role=computer`.

### 3.4 Identity, routes, services

The device id is the installation id already stored beside the pair file (`identity.json`, 16 hex). A new installation is a new id. A restart is not. The id is not `sha256` of a URL, not `sha256` of the pin, and not the first 16 hex of the pin. Those three derivations are the duplicate rows in §2.

```text
Peer
    id                 installation id
    display_name
    routes[]           how to dial it right now
    pairing            verifying | paired | revoked
    services           what the manifest last said was available
```

```text
Route
    url
    transport          lan | tailscale | tailscale-serve
    trust              pin | system
    last_seen
    last_success
```

A virtual adapter is not a route the phone is offered. LAN, a Tailscale `100.x` address, and a `*.ts.net` name are routes on the one peer. The phone uses a route that is already healthy. It does not open a new pair to add one.

The TLS pin is a property of a route, not of the device. Renewing the certificate without changing the key updates nothing the user sees. Replacing the key requires the peer to prove it still holds the token, or an explicit confirm on the device that stored the pin. mDNS repeating `id` is not that proof. [tanit-mesh.md](tanit-mesh.md) §1 already separates the installation id from the TLS key. `peer_fp` stays empty until both platforms can hold a long-term key. This model does not wait on that key, and it does not invent a second id format.

One profile is one identity. A second node on the same computer is a second profile with its own id, its own pair file, and its own listener. The default install has one profile.

### 3.5 Manifest

`GET /v1/lan/info` grows a service list. The open response is enough to pair and to recognize a device: protocol, id, name, role, whether a ticket is open, and the fingerprint the TLS handshake just presented. The service map is on the authenticated response.

```json
{
  "protocol": 2,
  "device_id": "7b31f8c2e5f60718",
  "name": "Living Room Computer",
  "role": "computer",
  "services": {
    "pairing": { "available": true },
    "vfs":     { "available": true },
    "audio":   { "available": true },
    "video":   { "available": true },
    "agent":   { "available": false }
  }
}
```

`agent: false` is how the phone hides chat. The other services stay. Later capabilities (a hardware bridge, a transcription worker, a schedule) are further entries on this map. They are not new device types and not new ports.

### 3.6 Reconnection

One router in `server.cpp` dials for the folder client, the audio client, the video client, and the agent client. The phone and the desktop compile that router. Kotlin does not keep a second route table.

1. Reuse a healthy connection.
2. Try the last route that succeeded.
3. Try a LAN route discovered since.
4. Try a known tailnet route.
5. Browse again.
6. Mark the device offline when nothing answered.

A route that is working stays the one in use. Finding a LAN address does not tear down a healthy tailnet connection. A failed write is not retried blindly. The peer may already have the bytes.

| What changed | What the router does |
|---|---|
| Phone joins another Wi-Fi | Drops routes that used the old network and browses again |
| Computer's DHCP address changes | Verifies the new advertisement, then updates the route |
| Bound port changes | Updates the route. The pair stays |
| Tailscale comes up | Adds the tailnet route after §3.7 accepts it |
| Phone is home again | Prefers a healthy local route when one is already up. It does not preempt a working tailnet call |
| Agent starts or stops | Updates `services.agent`. Files and audio are untouched |
| Peer sleeps | Shows offline |
| Peer wakes | Dials the last good route, then browses |

### 3.7 Tailscale and everywhere else

mDNS does not cross a guest network, a VLAN, or a tailnet. The ways back, in the order a paired device tries them:

| Way back | Setup | A port change |
|---|---|---|
| Local mDNS | Automatic | The SRV port is the new route |
| Saved routes | Automatic after pairing | Works while one saved URL still answers |
| Tailscale address or MagicDNS | Uses a tailnet that is already up | Needs a port the device already learned, or another row in this table |
| Tailscale Serve | A stable HTTPS name, optional | Works when the forward target follows `bound_port`. That follow is not built |
| Unicast DNS-SD | Advanced | The SRV port is the new route |
| A private rendezvous | Later, optional | A paired device reads a short-lived endpoint list and then dials direct |

A new tailnet URL is attached to an existing peer only after the device proves it is the one already paired: the stored token still works on that connection, or the user confirms. An observed source address is not stored as a dial URL, and `100.64.0.0/10` is not given priority in the pair file. A hostname that answers is not that proof. The client does not clear the LAN pin and does not send a bearer just to find out. A Serve certificate uses system trust (`trust=system`). The LAN certificate stays pinned (`trust=pin`). They are two routes.

Funnel stays off. A rendezvous, if it is built later, stores authenticated endpoint announcements. File bytes, audio, and tokens do not go through it. It does not punch NAT. A relay would be a separate feature. It waits until LAN and tailnet reconnect are solid.

### 3.8 One scan

The list has three states.

| State | Meaning |
|---|---|
| Discovered | A nearby advertisement. No token stored |
| Paired | This device id is known. Grants are still off |
| Sharing | The owner of that resource has turned a grant on |

One confirmed code establishes the relationship in both directions. Each side learns the other's installation id, pin, and a dial token for the listener it will call. Grants stay off until the owner of that resource turns one on. Access one way does not grant access the other way.

```text
Computer allows the phone:   files off,  assistant on,  audio off
Phone allows the computer:   photos on,  microphone off, screen off
```

The code is a one-time invitation, `tp1_`, same lifetime and lockout as today. It is not a token, and it is not a serve key. The normal list shows the name, how it is reached (Wi-Fi, Tailscale, offline), and the grants. It does not show addresses, ports, pins, or tokens.

Adding a device is "find nearby" or "scan a code." Discover fills the route on a device that is already paired. It does not pair by itself.

The mutual exchange is the part the current phone handshake does not do. The listener returns one token, and the scanner never sends its own address. Section 6 says what has to be true before this replaces the second code.

### 3.9 Settings

The default is enough: a device name, sharing on, discoverable on, and Tailscale used when the tailnet is already up.

Configured values and the live listener are different objects. The settings form patches the configured object. It does not rebuild an argument vector from the fields it happens to show. That rebuild is why saving the agent form deletes `--lan-port`.

Advanced settings hold a fixed port, a range, the interfaces, extra endpoints, and extra profiles. The card shows the bound port as the effective value, next to the configured one when they differ.

### 3.10 Firewall and plain failures

A rule that allows only TCP 8093 does not allow the next port `auto` binds. The useful rule is the node program, on private network profiles, for the configured range when the profile uses one. `ephemeral` needs a program rule, because the port is not known ahead of time. The installer does not open every port on every profile.

| What failed | What the user sees |
|---|---|
| Firewall | Allow Tanit on this private network |
| Client isolation | Devices on this Wi-Fi cannot see each other |
| Peer asleep | Offline |
| Preferred port taken, `auto` moved | Connected. The advanced card shows the port that bound |
| Preferred port taken, `fixed` | That port is already in use |
| Agent stopped | The assistant is not running |
| Grant off | This device is not sharing that |
| Key changed | Confirm this device again |

### 3.11 One listener per profile

The ownership lock is the profile id. It is not the port.

A second `node serve` for that profile finds the live process, reports its bound endpoint, and can talk to it over the local IPC that already exists. It does not bind another socket with the same device id and a second pair file. Two profiles on one computer are two devices, on purpose.

The runtime file is local coordination, not a credential store. The OS lock and the live process win when they disagree.

```json
{
  "pid": 12940,
  "device_id": "7b31f8c2e5f60718",
  "https_port": 8097,
  "http_port": 51321,
  "status": "ready"
}
```

Today the IPC label ends in `:<port>` (§1). A same-profile listener on a new port walks past that check. The profile lock is the replacement.

### 3.12 Where it lives

The pieces land in the groups `packages/server.cpp` already has. This does not add a layout beside `node-core`, `node-transports`, and `node-features`. The allow decision in §11 uses the existing [`packages/acl.cpp`](../../acl.cpp/README.md). That library is already the role engine. The mesh links it when §11 starts. It does not grow a second one inside `PairStore`.

| Piece | Where |
|---|---|
| Installation id, pair file, grants, bind, the profile lock | `node-core`. The file stays here. §11's allow check is `pm::acl::Policy`. The node registers the capability names |
| mDNS announce and browse, the TLS proxy | `node-transports` (beside `mdns_win.cpp` and `lan_win.cpp`) |
| Service manifest, the agent route adapter | `node-features` |
| Peer routes and the dial order in §3.6 | The dial side `server.cpp` already owns. Phone and desktop compile it |
| Files | `vfs.cpp` |
| Agent implementation | `llm.cpp`. The node does not load the model |
| Sockets, HTTP, TLS, secure storage | `commons.cpp` |
| QR, the device list, settings | The Windows shell and the Android app |

## 4. Scenarios

| Situation | Today | After |
|---|---|---|
| Same Wi-Fi, agent up | Discover may save 8091 or 8093. **Use** can store `test`. The code says 8091 | One node record at its bound port. Chat is on because the manifest says so. The code is that node's |
| Agent stops while a phone is in a folder | The phone is often on the agent's port, so files go with it | The node stays. The folder and the audio stay. Chat leaves the manifest |
| Agent starts later | A second advertisement appears and the code moves to 8091 | `services.agent` becomes available. The route does not change |
| Only the node is up | Discover finds 8093, **Use** is **401**, and there is no code unless `--pair` was passed | The node is discoverable, pairable, and serves files and audio. Chat is absent |
| Both processes advertising | Two records, one name, ports 8091 and 8093 | During the move, both records carry the same installation id and different `caps`, and the phone shows one device. After the adapter, only the node advertises |
| Second `node serve`, same profile, any port | Same port: **400**, **401**, or `already served by`. Another port: a second identity | Refused. The user sees the endpoint the live process already bound |
| Two profiles on one computer | Not a concept. Both would fight over one `identity.json` | Two devices, two ids, two listeners |
| Three adapters | Three rows | One device. A virtual adapter is not offered |
| One phone code | One direction | Both directions paired. Grants still off |
| Both phones share | Two codes | One code. Each owner turns on what they share |
| Guest Wi-Fi, VLAN | No mDNS. A saved or typed URL works | Saved routes, then the tailnet. The pair is unchanged |
| Tailscale `100.x` after a LAN pair | A new row | A route on the same peer, after the token still works or the user confirms |
| `*.ts.net` | Probe 8091, then 443. Editing the URL clears the LAN pin | A `tailscale-serve` route with system trust. The LAN pin stays on the LAN route |
| Typed URL and a serve key | Whichever process holds the key | Still the unpaired web-client path. It is not a pair |
| MCP | Its own type and port | Unchanged |
| DHCP or port change, same installation | The old URL remains and the new one is added as another device | The route updates. The token stays |
| New installation, new key | Desktop rows are revoked | Confirm again. mDNS claiming the old id does not rotate the pin |
| Save settings | The agent form can delete `--lan-port` | The configured port is unchanged. The card shows the bound port beside it |
| Firewall allows only 8093, `auto` binds another port | The phone cannot connect, with no explanation | `fixed` fails and says the port is blocked. `auto` says it is using another port, which a program rule would have allowed |

## 5. What stays

- Chat, tools, models, and consent stay implemented in `llm.cpp`. The node forwards. It does not absorb that process.
- A confirm stores every grant off. The owner turns a grant on ([tanit-mesh.md](tanit-mesh.md) §3).
- The token is not the grant. The serve key is not a pair. The invitation is not a token.
- Direct vfs, audio, and video stay on the pinned connection. `encryption.cpp` stays unlinked.
- `tanit://pair?v=1` stays valid through the move.
- Funnel stays off.

## 6. Still to verify

Two parts of §3 are ahead of this tree. They do not land on a guess.

**Agent adapter.** This is in the tree. The node forwards the allowlisted routes to `127.0.0.1` while that port's `/health` names `tanit-llm-agent`. `npm run test:node-agent` covers a consent body, a server-sent chat stream, files staying up after the agent stops, a client hop that is not forwarded, and a path that is not in the list. Audio stays on the node. The agent does not bind TLS when a node already serves that installation. A standalone agent, with no node up, still does.

**One-scan mutual pair.** This is in the tree. `POST /v1/lan/pair` on the phone (`listener.cpp`) and `complete_pairing` (`lan_win.cpp`) store the scanner's listen address and a wrapped return token when both are present. The listener's token comes back in the same response, and the scanner stores its hash of the return token. The ticket secret still crosses once. Grants stay off. `npm run test:phone-peer` reads both ways after those grants are turned on, and neither read succeeds before that. A scanner that omits the new fields still pairs one way. The folder announcement stays.

**IPC.** The profile lock replaces a label that ends in the port. The tray, `run_desktop`, and a hand-started `node serve` have to agree on that lock before a second port is treated as the same device.

## 7. Order

| Phase | Change | Result |
|---|---|---|
| 0 | Configured port and bound port are different fields. Bind, then advertise | Startup reports the port that is real. Saving settings keeps a configured port |
| 1 | Pair rows key on the installation id. Routes replace URL-keyed rows. Ambiguous legacy rows are not merged by name or address | The duplicate computers in §2 stop growing |
| 2 | The router in §3.6. mDNS updates a route when the SRV port changes | A DHCP or port change reconnects |
| 3 | One public node advertisement. While the agent is still public, both records carry the same id | Starting the agent no longer looks like a new computer |
| 4 | The agent adapter | Chat uses the same URL as files. Stopping the agent removes chat only |
| 5 | Mutual confirm, after §6 | One code pairs both directions |
| 6 | Advanced port policy, firewall copy, the messages in §3.10 | A blocked port is explained |
| 7 | Rendezvous, optional | A paired device can learn an endpoint when multicast and the tailnet are both absent |
| 8 | §11. Rule evaluator, then version 4 and the owner | Groups are whole rules. One process writes the pair file. A confirm still grants nothing |

Existing pair rows move only when the id is already the installation id, or when a live connection proves the token. A display name or a shared IP is not enough to combine two rows or to combine their grants.

## 8. Driving a test without the camera

A logged-in desktop and an adb-connected phone or emulator can confirm a pair without a QR image. The invitation is still `tanit://pair?v=1` with the one-time `tp1_` secret. The phone still checks the pin before it sends that secret. Nothing in this path skips the handshake.

The desktop listener already returns that URI from the local `pair` IPC action (`desktop.cpp`) and prints it when `--pair` opens a ticket. `TANIT_LAN_NO_QR_WINDOW=1` skips the bitmap window. The tray sets that variable. `ChatActivity` is the `tanit://pair` view target, and `LanPair.accept` runs the same confirm the camera does.

```text
npm run android:pair
```

That command asks the running node, or the agent when no node is up, for the link and delivers it with adb. It refuses an install that is not debuggable. The link is not printed.

`singleTop` delivers a second link to `onNewIntent`. The emulator reaches this machine as `10.0.2.2`. The test rewrites only the host in the link. The pin does not depend on the hostname. A phone on the same Wi-Fi keeps the address the listener published.

Release builds keep the view target, because opening a pairing link is a real confirm. They do not grow a second confirm. A lab command that mints a ticket and pushes it to an adb device exists only in a test build. A release build has no such command, no debug button, and no route that pairs without the secret.

## 9. Implementation

Four slices. The first two ship without moving chat and without the mutual handshake. `npm run android:pair` is the phone check for each of them. `npm run test:node-serve`, `npm run test:node-peer`, and `npm run test:phone-peer` cover the desktop and the two phone listeners. `npm run build:cpp-fast` rebuilds `tanit-cli` and the UI. `npm run android:run` installs the debug app.

### Slice 1 — one id, one bound port

The listener already binds the TLS socket and then registers mDNS with that socket's port (`lan_win.cpp`). The bugs are around that call.

- Stop storing "HTTP plus one" as the port a peer dials. `desktop.cpp` uses `lan_port > 0 ? lan_port : port + 1` only as a candidate. After `listen` returns, the runtime file and the ticket use the port the socket bound.
- `settings_services.cpp` rebuilds the agent argument list from the fields on the form and drops `--lan-port`. The form patches the configured port. It does not rewrite the whole argument vector. The node's TLS port is a field on that same configured object, next to the agent's HTTP port.
- `ServiceLaunchSettings` gains the last bound TLS port. `apps/settings` `ServicesSettingsPanel` shows the configured port and the bound port as different values.
- `node serve` for one profile takes a profile lock, not a lock whose name is the port (`listener_already_serving` in `desktop.cpp`, the tray check in `pm_image_cmd_tray.cpp`). A second start prints the live endpoint and does not bind. Two profiles stay two listeners.
- `auto` tries the last bound port, then 8093. `fixed` exits when that port is taken. `range` and `ephemeral` wait.

Done when acceptance rows 1, 8, and 15 pass, and saving settings no longer removes a configured TLS port. Chat is still on the agent. Phone-to-phone is still one direction.

### Slice 2 — routes, not extra devices

- A pair row keeps the installation id from `identity.json`. `LanPair` stops using the first 16 hex of the pin when `host_id` is missing. `PhoneVfs.ensurePeer` stops calling `derive_peer_id` on the pin or the URL. Those three ids are why one computer is three rows.
- `urls` becomes the route list: url, `lan` or `tailscale` or `tailscale-serve`, and `pin` or `system`. A virtual adapter is not added. A new `100.x` or `*.ts.net` address is added only when the stored token still works on it, or the user confirms. Editing a Tailscale name does not clear the LAN pin.
- The phone list keys on the installation id. `LanEndpointBook.mergeHits` stops keying on the URL. `siblingTargets` fills routes on the row that already has that fingerprint.
- TXT grows `v=2` and `id` on the desktop (`register_mdns` in `lan_win.cpp`) and on the phone (`LanAdvertise`). `v=1` stays an address to probe. An advertisement whose `id` matches and whose `fp` does not is ignored. The stored pin stays.
- One dialer in `server.cpp` chooses the route: healthy connection, last success, a new LAN route, a known tailnet route, then browse. The phone calls it through JNI. Kotlin does not rank URLs. A failed write is not retried.
- While the agent process is still its own listener, its advertisement carries the same installation id and `caps` that name the agent. The phone shows one device. The code is issued by the node (`find_pair_host` in `FilePanelSourceCatalog.cpp` today prefers the agent). Chat keeps using the agent URL until slice 3.

Rows that are not already the installation id, and that cannot prove the token on a live connection, stay as they are. A shared name or a shared IP does not combine them.

Done when acceptance rows 3, 4, 6, 11, and 13 pass. `npm run android:pair` still stores one row for the node.

### Slice 3 — chat on the node

`node_agent_forward.cpp` is the adapter from §3.1. `GET /v1/lan/info` adds the service map for a serve key or a paired token. Stopping the agent sets `agent` to false and leaves files and audio on the same URL. When a node already serves the installation, the agent does not bind TLS or advertise. A standalone agent still does.

`npm run test:node-agent` is the row 2 check: a consent body, a server-sent chat stream, and files still reading after the agent stops. The phone's `X-Tanit-Lan-Hop` is not forwarded. A path the node did not list is not forwarded. `npm run test:agent-lan` still covers the agent on its own.

Done. Acceptance row 2 passes at the node. A phone reading a file during that stop is the same URL and the same token; the lab phone pass is still `npm run android:pair`.

### Slice 4 — one code, both directions

Done. One confirm stores a dial row on both sides. `listen` and `return_token` travel with the ticket secret. Grants stay off. A scanner that omits those fields still pairs one way. `npm run test:phone-peer` covers both directions from one confirm, then the older announce. `npm run android:pair` is still the lab check for a phone and an emulator. It was not run for this slice.

Firewall copy, the plain messages in §3.10, and a rendezvous stay after this. They are not required for the four slices above. §11 is the access redesign after that. The pair file those slices write is version 4.

## 10. Acceptance

The default path is: install on both devices, open devices, choose the computer, confirm, choose what to share. No address, no port, no serve key, no fingerprint, and no choice between agent and node.

| # | Case |
|---|---|
| 1 | The preferred port is already taken by another program |
| 2 | The agent starts, and later stops, while a phone is reading a file |
| 3 | The computer gets a new DHCP address |
| 4 | The phone moves between Wi-Fi and Tailscale |
| 5 | Two phones are paired in both directions by one confirm |
| 6 | Several adapters produce one device row |
| 7 | Two profiles on one computer stay two devices |
| 8 | A second `node serve` for the same profile does not bind |
| 9 | The firewall blocks the fallback port, and the message says so |
| 10 | mDNS is blocked. A saved route or a confirmed tailnet route still connects |
| 11 | An advertisement repeats a known device id and presents a different key. The stored pin stays |
| 12 | The TLS key changes. The user is asked to confirm. The row is not rewritten from TXT |
| 13 | A paired device reconnects after an upgrade |
| 14 | A transfer in progress loses the network and is not written twice |
| 15 | Saving settings keeps a fixed port and shows the bound port beside it |

## 11. Access, groups, and one owner

This is the design after the four slices. Mesh groups are deferred. Version 3 and a file lock that any local process can take are what the pair file does now. Nothing here changes the pairing handshake, the token, or the rule that a confirm stores every grant off.

What is in the tree, without groups: `pm::acl::Policy` checks independent rules, and `grant_authorize` does the same when a capability object contains `rules`. A read on `mount:photos` and a write on `mount:documents` stay two rules. The saved `level` is `off`, so a reader that only understands the single level does not inherit the wider one. A folder write asks again for that mount. A confirm still writes one level and no `rules` array.

[`packages/acl.cpp`](../../acl.cpp/README.md) answers two questions. The role engine already evaluates `vfs-settings.json`. `pm::acl::Policy` evaluates independent rules: a subject, a capability, an operation, a resource, and the conditions on that one rule. The mesh, the folder host, and a later vault each register their own vocabulary. The library does not contain `audio.capture`, `chat.turn`, or a bearer token.

`PairStore` keeps the row: installation id, trust, token hash, pin, routes, and the wrapped dial token. It stops being the place that interprets a level. Kotlin and TypeScript show the decision the owner returned. They do not run a second copy of the evaluator.

### 11.1 Subjects

A subject is `kind:id`. The kinds are `device`, `user`, `group`, and `role`. The id has no colon. A folder user, a paired device, and a group cannot collide by sharing a bare string.

| List | Subject | Where it is stored |
|---|---|---|
| Folder group | `user:<uuid>`, `user:anonymous`, or `user:authenticated` | `vfs-settings.json` beside that folder |
| Mesh group | `device:<installation id>` | The version 4 pair file |

A folder group named `family` and a mesh group named `family` do not share members. Linking `acl.cpp` does not apply `vfs-settings.json` to a paired phone. A mesh allow is "may this device call this capability on this resource." A folder allow, once a host turns it on, is a later check inside a mount the mesh allow already passed. The host maps a device to a folder user explicitly. The peer id is not that user.

For the first mesh release a group stores its rules directly. A reusable `role:` can name a shared rule set later. Nested mesh groups wait. Role parents stay available, with cycle detection and a depth limit of 8.

### 11.2 Strings outside, a decision inside

Capability ids, operation ids, levels, subjects, groups, and resources are strings on disk, on the wire, and in Kotlin, TypeScript, JNI, and IPC. `Decision` is the stable set: `Deny`, `Allow`, `Ask`, `Unsupported`. Callers see `deny`, `allow`, `ask`, and `unsupported`. The compiled form inside the owner is an operation mask and integer capability ids. That form is not serialized.

`off` is not a level in the registry. A rule stored as `off` contributes nothing. `ask` is a level whose decision is Ask for the operations that level lists. Ask never becomes Allow inside the rule.

The node registers the vocabulary. Adding a capability is a registration, not a change to `acl.cpp`. The local executable is the list. A peer cannot supply a new capability or a new operation. Unknown names still round-trip in the pair file and stay unauthorized until this build registers them and the owner accepts the stored rule on purpose. An upgrade does not turn a previously ignored grant on by itself.

A missing `resources` field means every resource that capability publishes. An empty array matches nothing. Version 3 already uses that split: a missing list is unrestricted, and an empty or malformed list allows none (`grant_resource_policy`). Version 4 keeps the split. Migration must not turn a missing list into `[]`, or an empty list into a missing field. Resource ids match in full. The version 3 `prefix*` form is not part of this evaluator.

The operation lists below are the ones `grant_authorize` already uses. A new route registers its operation before a rule can allow it.

| Capability | Levels and the operations they cover |
|---|---|
| `vfs` | `read`: list, stat, read, resolve. `write`: those, plus write, mkdir, move, delete. `ask`: the write set, answered as Ask |
| `search` | `metadata`: query. `content`: query, read. `ask`: those, answered as Ask |
| `audio.capture`, `video.capture`, `chat.turn`, `tools.call` | `use`: the operations that route registers. `ask`: the same operations, answered as Ask |

A level the capability did not register is rejected and the file stays as it was. `write` on `audio.capture` is that case.

### 11.3 Whole rules

A group is local. It has an id, a display name, device members, and rules. It has no token, no pin, and no route. Nothing dials a group. Membership is an edit on this device. A peer cannot add itself. A new group has no rules and no members. A confirm does not add the new device to a group.

Each rule is one capability, one level, one resource set, and one condition set. The check walks the device's own rules and the rules of each group it belongs to. It does not merge those fields into a new rule.

Family grants `vfs` `read` on `mount:photos`. Work grants `vfs` `write` on `mount:documents`. The phone is in both. The phone can read photos and write documents. It cannot write photos. A merge that took the higher level and the union of the resource lists would allow that write. That merge is not this check.

The same rule applies to networks. A write limited to `lan` and a read limited to `vpn` do not become a write on the VPN.

| Matching rules | Decision |
|---|---|
| One rule allows the operation on that resource under the current conditions | Allow |
| None allow it, and one rule asks for it | Ask |
| None match | Deny |

`off` adds no row to that table. There is no negative rule in version 4. Taking the device out of the group is how a group grant goes away.

These gates run before the rule check, in the owner. A group rule cannot override them.

| Gate | Decision |
|---|---|
| The peer is not paired, or the credential epoch moved | Deny |
| The resource is not published, or the vault that holds it is locked | Deny |
| This build has no such capability or operation | Unsupported |
| The folder ACL, when that host is on, denies the path | Deny |

Every layer that applies has to allow the request. Mesh allow and folder deny is deny. Ask is not yet permission: the owner collects consent, then checks the gates and the rules again. VFS containment still applies after an allow.

One device's groups do not travel. Desktop B being in a group on phone A does not put desktop B in a group on phone C, and it does not let phone C read A by asking B.

### 11.4 What the peer is shown

`GET /v1/lan/grant` returns the rules that apply to the caller. One level per capability cannot represent a read on photos and a write on documents. The body is the rules, not a merged level.

```json
{
  "revision": "42",
  "capabilities": {
    "vfs": {
      "revision": "18",
      "rules": [
        { "level": "read", "resources": ["mount:photos"] },
        { "level": "write", "resources": ["mount:documents"] }
      ]
    }
  }
}
```

Revisions are decimal strings on the wire and `uint64` in the owner. The body has no group names, no member lists, and no other device's rules. A directory entry still lists operations in `can`.

A group edit rebuilds the compiled rules for every member of that group, bumps the store revision and those members' capability revisions, and drops their session admission. Comparing two policies to decide whether the change was only a widening waits until a request rechecks the resource it is touching. Until then, a group change invalidates the members it affected.

The generations stay separate. The store revision moves on every committed edit. The pairing generation moves when a pair is established. The credential epoch moves when the token changes. The capability revision moves when that subject's rules change. A vault generation moves when the vault locks. `LiveSession` watches the ones it consumed.

### 11.5 Version 4

The file stays `lan/devices.json`. This build reads and writes version 4 only. Versions 1, 2, and 3 are refused. Delete the file and pair again. There is no migration and no `groups` array.

Identity, trust, `token_sha256`, `tls_fp`, `urls`, and `dial_token` stay on the device row. A known capability is `revision` and `rules`. A capability `level` is invalid. A rule level is `off`, `ask`, `read`, `write`, `metadata`, `content`, or `use`. `on` is not a rule level. A confirm writes one `off` rule for every known capability.

```json
{
  "version": 4,
  "identity": "7b31f8c2e5f60718",
  "devices": [
    {
      "id": "a1b2c3d4e5f60718",
      "trust": "paired",
      "allow_peer": {
        "vfs": {
          "revision": 1,
          "rules": [ { "level": "off" } ]
        }
      }
    }
  ]
}
```

A re-pair clears that device's rules and stores every rule `off`. A capability this build does not register is copied through and stays unauthorized. Readers reject version 5 and above the same way. An unknown version is a hard error, not an empty peer list.

### 11.6 One writer

The file lock on `devices.json` makes one read-modify-write atomic. The node, the CLI, and a settings action in another process can still each be a writer, one after another. The profile's live node is the writer. §3.11 already refuses a second `node serve` for that profile.

| Caller | What it does |
|---|---|
| Settings and the device list | Send the edit over the local IPC the tray already has. They do not open `devices.json` |
| CLI pair, grant, group, and revoke | Send that IPC while the node is up. While it is down, the command takes the profile lock, applies the one edit, and exits |
| Agent | Does not write the pair file. A grant change is IPC to the node |
| Phone UI | JNI into the listener process. Kotlin does not write the file |
| A second node for the same profile | Does not bind, and does not open the pair file |

Authorize for a request runs in the owner against the compiled snapshot. A cache in another process is a display copy. The owner compiles the snapshot when a write commits. A request looks up the subject and walks that subject's rules. It does not parse JSON, walk the file, or rebuild a group on the hot path.

Each action carries the store revision the editor last read. A mismatch is rejected and the file stays as it was. The reply is the new revision or the error. The reply does not include a token, a pin, or a dial secret.

| Action | Effect |
|---|---|
| `pair.apply` | The confirm `confirm_pair` already performs. Grants off, no group membership |
| `grant.set` | Replace the rules of one peer or one group |
| `group.members` | Replace one group's member list. Every member is a current device row |
| `pair.revoke` | Drop the token, clear the rules, remove the id from every group, cancel sessions |

The file lock remains the backstop for the CLI command that runs while the node is down, and for a crash during the rename.

### 11.7 Order

The evaluator is in the tree: `pm::acl::Policy` in [`policy.hpp`](../../acl.cpp/include/pm/acl/policy.hpp), exercised by `packages/acl.cpp` `npm test`. PairStore writes version 4. Firewall copy and rendezvous do not block the rest, and the rest does not block them.

| Step | Change | Result |
|---|---|---|
| 1 | Rule check in `acl.cpp`, and the same check on one peer's `rules` | Done. Photos and documents do not combine. Groups are not written |
| 2 | Version 4 is the only pair file. Each capability is `rules`. A confirm writes every rule `off` | Done. Versions 1, 2, and 3 are refused |
| 3 | Confirm, grant, and revoke go through the owner while the node is up, with the expected revision | Done. A mismatch is rejected and the file stays. While the node is down, the command writes once under the file lock |
| 4 | Groups | A later edit can add a group, which this design still describes and this build does not create |

Done when a grant edit from the CLI, with the node up, does not write the file itself; a peer in two groups gains each group's rule unchanged; a confirm adds no membership; revoke removes membership and cancels the token; and a stale revision is rejected.
