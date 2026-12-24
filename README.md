# zss

`zss` scans a website and reports the stack it appears to run on: frontend and
backend frameworks, CMS, site generator, build tool, web server, hosting and
CDN. Each finding comes with a confidence score, and with the evidence behind
it when you ask.

```
$ zss jquery.com
╭─ jquery.com ─────────────────────────────────────────────────────── 4 found ─╮
│ Page      https://jquery.com/                                                │
│           200 OK, 3 scripts read                                             │
│ Frontend  jQuery 4.1.0   ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
│ Backend   PHP 8.4.29     ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
│ CMS       WordPress 7.1  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
│ CDN       Cloudflare     ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
╰──────────────────────────────────────────────────────────────────────────────╯

1 target scanned: 4 technologies found
```

Everything is inferred from outside, from what the server sends back. A result
is an informed guess: a site can hide what it runs on, or claim to run on
something else.

## Install

```
cargo install zvado_stack_scanner
```

The crate is called `zvado_stack_scanner`; the command it installs is `zss`.
Building needs a C compiler, because the cryptography library (aws-lc) is
compiled from source.

To build from a checkout instead:

```
git clone https://github.com/viktor111/zvado_stack_scanner
cd zvado_stack_scanner
cargo install --path .
```

## Usage

```
zss [OPTIONS] [TARGET]...
```

A target is a host, `host:port`, either of those with a path, or an `http` or
`https` URL. A target without a scheme is scanned over HTTPS.

```
zss github.com example.com:8443/app http://example.org
zss nextjs.org --explain                   # show the evidence
zss -f sites.txt -o table                  # targets from a file, one row per technology
zss -f - < sites.txt                       # targets from stdin
zss example.com -o json                    # for scripts
zss example.com -m 0                       # include the unlikely guesses
zss example.com --no-scripts               # one request: the page and nothing else
zss example.com --follow-apis              # also look at the API hosts its code calls
zss example.com --deep                     # also see how it answers for a page that is not there
zss example.com --no-dns                   # leave the DNS out of it
zss example.com --clearance                # get past a Cloudflare challenge yourself, and go on
zss example.com --browser 127.0.0.1:9222   # or have zss read the page from your browser
zss localhost:3000                         # a site on your own machine
zss wiki.corp.example --allow-private      # a site on your own network
zss staging.example.com --insecure         # certificate cannot be verified
zss example.com --rules my-rules.toml      # with rules of your own
zss -f sites.txt --save-snapshots kept     # keep what the sites sent
zss --replay kept                          # judge it again, without the network
zss --replay kept --score known.toml       # how good were the guesses?
```

A targets file has one target per line. Blank lines are ignored and `#` starts
a comment.

### Options

| Option | Default | Meaning |
|---|---|---|
| `-f, --file <PATH>` | | Read more targets from a file; `-` reads stdin |
| `-t, --timeout <SECONDS>` | 10 | Time allowed per attempt for a target: its redirects, its page, the page's scripts, the hosts followed from it and the missing pages asked for. At most 86400, which is a day |
| `-r, --retries <N>` | 1 | Extra attempts for a target that cannot be reached |
| `-j, --concurrency <N>` | 16 | Targets scanned at the same time |
| `-m, --min-confidence <PERCENT>` | 50 | Leave out technologies less likely than this |
| `-e, --explain` | | List the evidence behind each technology |
| `-k, --insecure` | | Scan sites whose certificate cannot be verified as well. No certificate is verified then, and the report of a site that was reached over TLS carries a note that says so |
| `--no-scripts` | | Read the page only, without fetching the scripts it loads |
| `--follow-apis` | | Also visit the API hosts that the site's code calls (see [API hosts](#api-hosts)) |
| `--follow-limit <N>` | 3 | Most API hosts followed from one site; needs `--follow-apis` |
| `--deep` | | Also ask the site for pages that are not there, and read how it refuses (see [Missing pages](#missing-pages)) |
| `--no-dns` | | Do not ask the DNS about the hosts that are visited (see [Names and addresses](#names-and-addresses)) |
| `--clearance` | | When Cloudflare answers with a challenge for browsers, pause and ask for what a browser got by getting past it (see [Challenges](#challenges)) |
| `--browser <ADDRESS>` | | When Cloudflare answers with a challenge, have the browser whose debugging port is at this address open the page, and read it from there (see [Challenges](#challenges)) |
| `--allow-private` | | Let a public site lead the scan to private addresses (see [Private addresses](#private-addresses)) |
| `-A, --user-agent <STRING>` | `zss/<version>` | What to send as the User-Agent header |
| `--rules <PATH>` | | Read more rules from a TOML file (see [Rules](#rules)); may be given more than once |
| `--save-snapshots <DIR>` | | Keep what each site sent in a file in this directory (see [Snapshots](#snapshots)) |
| `--replay <PATH>...` | | Judge saved snapshots again in place of scanning: snapshot files, or directories of them |
| `--score <PATH>` | | Set the results against a file of what sites are known to run on, and print a scorecard in place of the reports (see [Accuracy](#accuracy)) |
| `-o, --output <FORMAT>` | `card` | `card`, `table` or `json` |

## What is looked at

`zss` requests what a browser would: the target's page, following up to 10
redirects, and then the scripts the page loads. It asks for nothing else, and
it runs nothing it downloads. With `--follow-apis` it also requests the front
page of the API hosts that the site's code calls, and with `--deep` a page
that is not there, to see the error page. It also asks the DNS what it says
of the host, which takes nothing from the site. From all that it reads:

| Source | Examples |
|---|---|
| Response headers, of redirects too | `Server: nginx/1.25.3`, `X-Powered-By: Express`, `cf-ray` |
| Names of cookies that were set | `PHPSESSID`, `.AspNetCore.Antiforgery.…`, `laravel_session` |
| The page's HTML | `ng-version="17.3.1"`, `id="__NEXT_DATA__"`, `/wp-content/themes/` |
| `<meta>` tags | `<meta name="generator" content="Hugo 0.121.1">` |
| Addresses of scripts the page loads | `…/jquery-3.7.1.min.js`, `/build/assets/app-….js` |
| The code of those scripts, and of scripts written into the page | `rendererPackageName:"react-dom"`, `/*! jQuery v3.7.1 \|`, `__vite__mapDeps` |
| Issuer of the TLS certificate | certificates Amazon, Microsoft and Fastly issue for what they host |
| An error page, when that is what came back | `<pre>Cannot GET /x</pre>`, `Whitelabel Error Page`, `{"detail":"Not Found"}` |
| The host's name, and the names the DNS says it is an alias for | `my-app.vercel.app`, `shops.myshopify.com`, `d1a2b3.cloudfront.net` |
| The name servers of the site's domain | `ns1.vercel-dns.com` |
| What the DNS calls the address the page came from | `ec2-52-0-70-202.compute-1.amazonaws.com` |

At most the first 2 MiB of a page are read.

### Scripts

Most sites built with a JavaScript framework say so nowhere but in their
JavaScript: the framework is bundled into files with names like
`chunk-4f2a91.js`. So `zss` fetches the scripts a page names, in `<script src>`
and in the `<link>` tags that ask the browser to load modules ahead of time, and
looks in them for what survives bundling and minifying: licence comments, error
messages, and the names a framework or build tool keeps.

- At most 16 scripts are fetched per page, 6 at a time, the site's own before
  those from other hosts. The card says when there were more: `16 of 42 scripts
  read`.
- At most 4 MiB of a script are read, and 16 MiB of all the scripts of a page.
- Scripts share the page's `--timeout`. One that fails or comes late is left
  out; it is not an error.
- Scripts that the fetched scripts would load in turn are not followed.

`--no-scripts` skips all this and makes one request per target.

### API hosts

The page of a site built as an application says little about its backend. The
server that sent the page may be a CDN handing out files, while the work is
done by an API on another host, which the page's code calls. `--follow-apis`
looks at those hosts as well:

```
$ zss planetscale.com --follow-apis
╭─ planetscale.com ────────────────────────────────────────────────── 5 found ─╮
│ Page      https://planetscale.com/                                           │
│           200 OK, 16 of 18 scripts read                                      │
│ Frontend  React 19.3.1   ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  98%                           │
│ CDN       Cloudflare     ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
│ API       https://api.planetscale.com/                                       │
│           200 OK, named in the page                                          │
│ Backend   Ruby on Rails  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  98%                           │
│           Ruby           ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  98%                           │
│ Hosting   AWS            ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░░░░  80%                           │
╰──────────────────────────────────────────────────────────────────────────────╯
```

What is found at a host is listed under it and is about that host. It is not
merged into the site's own list.

- The hosts are the ones in addresses written into the page and into the
  scripts that were read: `https://api.example.com/v1/users`,
  `wss://live.example.com`.
- A host is followed when it belongs to the site and is used as an API.
  - It belongs to the site when it is under the same registered domain:
    `api.example.com` for `www.example.com`. The public suffix list decides
    what that is, so two sites under `github.io` or `vercel.app` are not each
    other's.
  - It is used as an API when a label of its name says so (`api`, `api-eu`,
    `graphql`, `gateway`, `backend` and the like), when it is called under a
    path such as `/api`, `/graphql` or `/v2`, or when it is spoken to over a
    WebSocket. The site's own host on another port counts too, as on a
    developer's machine: `localhost:8080` for `localhost:3000`.
- Only the front page (`/`) of such a host is requested, once. Most APIs have
  nothing there and answer with 404 or 401, and the headers and cookies that
  come with the refusal are what is read. No scripts are fetched for the host
  and nothing is followed from it.
- A redirect within the host is followed. One that leads to another host,
  which is usually the site or its documentation, is not: what runs there is
  not what runs the API. The card says where it pointed (`sent on to …`), and
  the host is judged by what it sent with the redirect.
- At most 3 hosts are followed per site, the likeliest first.
  `--follow-limit` changes that, and a note says when there were more.
- API hosts on other sites are not followed. Those are mostly services the
  site buys, and what runs them says nothing about the site. A note names
  them, which says something by itself: a site that calls `api.sanity.io`
  keeps its content in Sanity. One of them may still be the site's own
  backend, on a hosting platform's domain or on a second domain of the same
  company. To look at it, scan it as a target: `zss shop-api.onrender.com`.
- The hosts share the target's `--timeout`. One that cannot be reached is
  shown with the reason under its address, and the target still counts as
  scanned.

An API on the same host as the page, under a path like `/api/`, is not another
host, and is not found this way. `--deep` is for that one.

### Missing pages

A page that loads shows what its author put there. A page that is not there is
answered by the framework, in its own words, and those are often the only
place a backend names itself. `--deep` asks for such pages:

```
$ zss httpbin.org --deep --explain
╭─ httpbin.org ────────────────────────────────────────────────────── 4 found ─╮
│ Page      https://httpbin.org/                                               │
│           200 OK, 3 scripts read                                             │
│ Deep      404 Not Found for a missing page                                   │
│           404 Not Found for one under /api                                   │
│ Frontend  React 18.3.1  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                            │
│             code in swagger-ui-bundle.js: version:"18.3.1",rendererPackageN… │
│             html data-reactroot=                                             │
│           jQuery 2.2.4  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                            │
│             code in jquery.min.js: jQuery v2.2.4 | (c)                       │
│             script /flasgger_static/lib/jquery.min.js                        │
│ Backend   Flask         ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░░░  85%                            │
│             error page The requested URL was not found on the server. If yo… │
│           Python        ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░░░  85%                            │
│             implied by Flask                                                 │
╰──────────────────────────────────────────────────────────────────────────────╯
```

Without `--deep` the same site shows React and jQuery and no backend at all.

- One page is asked for next to the target's page: `/zss-missing-page`, or
  `/app/zss-missing-page` for a page at `/app/`. The name says who is asking
  to anyone reading the site's logs.
- One more is asked for under each path the site's API answers at, because
  the API is often another program than the one that serves the pages, behind
  the same host: `/api/zss-missing-page`.
  - Those paths are the ones the page and its scripts name on the site's own
    host: `"/api/users"` gives `/api`, `"/graphql"` gives `/graphql`,
    `"/shop/api/v2/items"` gives `/shop/api`. A path counts when one of its
    first three parts is `api`, `graphql`, `gql`, `rest`, `rpc` or `wp-json`,
    or a version such as `v2` that is not a version of files
    (`/assets/v4/…`).
  - At most 3 such paths are asked under: first the ones that are named for
    what they are, then `/api`, then the ones that are only a version.
  - `/api` is tried even when nothing names it, being where an API usually
    is, unless the code already names 3 paths for what they are. A version
    alone does not take its place: `/v1`, `/v2` and `/v3` in the code leave
    room for `/v1` and `/v2` beside it.
- With `--follow-apis`, each host that was followed and answered is asked for
  `/zss-missing-page` as well. An API with nothing at its front page usually
  says more here.
- That is all that is asked: `GET` requests for one made-up name, one after
  the other. No path is tried because it might hold something: no admin
  pages, no configuration files, no list of common names. `zss` reads how a
  site refuses, and looks for nothing a site did not mean to hand out.
- What comes back with an error status (400 and above) is read as an error
  page, by the `error-page` signals of the [rules](#rules). The headers and
  cookies sent with it count like the page's own, whatever the status. With
  `--explain`, evidence from one of these requests says so: `(missing page)`,
  `(missing page under /api)`.
- A redirect is followed within the host only, as for an API host.
- The page's own response is read the same way when it is an error, with or
  without `--deep`.
- The requests share the target's `--timeout`. One that gets no answer is
  shown as such on the card, and the target still counts as scanned.

Many sites answer a missing page with a page of their own design, or with the
application itself, and then there is nothing more to see: the card shows the
status, and no technology is added.

### Names and addresses

A site that says nothing of where it is kept still has to be found, and how
it is found often tells. A platform hands out names under a domain of its
own, and a site with a domain of its own is made an alias for one of them:

```
$ zss fastapi.tiangolo.com --explain
╭─ fastapi.tiangolo.com ───────────────────────────────────────────── 3 found ─╮
│ Page      https://fastapi.tiangolo.com/                                      │
│           200 OK, 5 scripts read                                             │
│ Generator Zensical 0.0.67   ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                        │
│             meta generator: zensical-0.0.67                                  │
│ Hosting   Cloudflare Pages  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  95%                        │
│             host is an alias for fastapitiangolo.pages.dev                   │
│ CDN       Cloudflare        ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                        │
│             header cf-ray: a6ea4b4e6ff1ff42-HEL                              │
│             header server: cloudflare                                        │
│             implied by Cloudflare Pages                                      │
╰──────────────────────────────────────────────────────────────────────────────╯
```

The headers say Cloudflare, as they do for a great many sites. That this one
is published to Cloudflare Pages shows only in the name behind its own.

Three things are asked about the host that sent the page:

- **What it is an alias for**: its `CNAME` record, that name's, and so on, up
  to 8 names. This is where a hosting platform, a CDN or a site builder
  shows: `cname.vercel-dns.com`, `…cloudfront.net`, `shops.myshopify.com`.
- **What its address is called**: the `PTR` record of the address the page
  came from. Clouds and companies that rent out servers name their addresses,
  so a site on a server of its own, which sends nothing but `Server: nginx`,
  shows as `address is named ns3010315.ip-141-94-75.eu` (OVH) or
  `ec2-52-0-70-202.compute-1.amazonaws.com` (AWS).
- **Whose name servers answer for its domain**: the `NS` records of the name
  that was registered, which for `www.site.co.uk` is `site.co.uk`.

With `--follow-apis`, the first two are asked about each host that is
followed as well.

- The questions go to the name servers your machine is set up to use, the
  ones that were asked for the site's address a moment before. Nothing is
  sent to the site.
- Name servers tell least. Many a site has its DNS kept by one company and
  its pages by another, so the name servers of Cloudflare, Amazon, Azure and
  Google count for nothing: they answer for sites kept anywhere. Only the
  ones that come with the hosting are in the rules, and most of those are
  worth 50 to 60%.
- All of it is one [kind](#confidence) of evidence: an alias, a name server
  and an address that say Vercel have said it once. A header that says so
  too adds to it.
- The host's own name counts as well, with or without the DNS:
  `something.github.io` is on GitHub Pages.
- A platform on another's servers hides the other: Netlify and Heroku run on
  Amazon's, which shows in what their addresses are called, and a site on
  either is listed as that and not as AWS, unless more points to Amazon than
  to the platform.
- It costs no time to speak of. The questions are asked while the scripts are
  read, and each has a few seconds of its own to be answered, and no longer
  than the scan of the site has. A scan of the 139 sites zss is tried on took
  21 seconds with them and 21 without.
- A target given as an address, or by a name without a dot such as
  `localhost`, has nothing asked about it, and a private address is not
  asked what it is called.
- When the name servers do not answer, a note says so and the scan is
  otherwise as it would be: what the other questions learnt is kept. After
  three hosts in a row that the name servers had a second or more to answer
  about, and said nothing of, the rest are not asked about. An address
  without a name is no failure: most have none.
- When a proxy is configured through the environment (`HTTPS_PROXY` and the
  like), the DNS is not asked at all. The proxy looks the names up, and `zss`
  looks none up on its own account: a name is resolved on your machine only
  for a request that your settings send past the proxy. The address an
  answer came from is the proxy's then, and is not reported.
- `--no-dns` leaves the DNS alone. The host's own name still counts.

### Private addresses

A redirect says where to go next, and a page names the scripts to fetch and
the hosts its code calls, so the site being scanned chooses where `zss`
connects. A site on the public internet could point it at `localhost` or at a
device on your network. Browsers refuse that, and so does `zss`: a redirect to
a private address stops the scan with an error, and scripts and API hosts on
private addresses are left alone (a note says how many).

Names are checked as they are resolved, at the moment of connecting. One that
resolves to a private address is refused the same way, and one that resolves
to both kinds is connected to at its public addresses only. An IPv6 address
that carries an IPv4 one (NAT64, 6to4) is as private as the one it carries.

A target that you write as a private address or as `localhost` is your own
choice, and is scanned in full with whatever it leads to: `localhost:3000`,
`192.168.1.10`. A target given by any other name is held to public addresses
like everything else, because what a name resolves to is decided by whoever
keeps its DNS, and a site could have the guard taken off that way. So a host
on your intranet that you scan by its name needs `--allow-private`, which
lifts the restriction for every target:

```text
$ zss wiki.corp.example
╭─ wiki.corp.example ────────────────────────────────────────────────── error ─╮
│ the name resolves to a private address (--allow-private scans it regardless) │
╰──────────────────────────────────────────────────────────────────────────────╯
```

When a proxy is configured through the environment (`HTTPS_PROXY` and the
like), the proxy resolves the names of what goes through it, where `zss`
cannot check them: of those requests, only the ones for an address written
out as numbers are refused. What your settings send past the proxy is checked
as usual.

### Challenges

A site behind Cloudflare's check for browsers answers every request with a
403 and a page whose script a browser runs to be let through. `zss` runs no
script, so that page is all it gets, and the report says so:

```
│ Note      Cloudflare answered 403 Forbidden with a challenge that only a     │
│           browser gets past, so the site behind it was not reached and what  │
│           it runs on does not show (--clearance and --browser let a browser  │
│           of yours get past it)                                              │
```

With `--clearance`, `zss` pauses at such a site and asks you for what your
browser got when you got past the challenge yourself, and then scans the site
with that:

```
$ zss example.com --clearance
example.com: Cloudflare answered with a challenge that only a browser gets past.
  Open https://example.com/ in a browser that reaches the site from this machine's address,
  and when the page shows, give what the browser holds. An empty line leaves the site as it is.
  Cookie cf_clearance: bYp3…
  User-Agent of that browser: Mozilla/5.0 (X11; Linux x86_64) …
  asking again with it
  the site let the scan through
```

- What is asked for is the cookie `cf_clearance`, which the browser's
  developer tools list among the site's cookies, and the browser's
  User-Agent, which `navigator.userAgent` gives in its console. The cookie
  can be given as its value, as `cf_clearance=…`, or as the whole `Cookie`
  header of a request, of which only the clearance is taken.
- A clearance holds only from the address it was got from. When `zss` runs
  on another machine than the browser, a server for one, the browser has to
  reach the site from there: `ssh -D 1080 that-machine`, and `localhost:1080`
  as the browser's SOCKS proxy, does that.
- It holds only with the User-Agent of the browser that got it, so `zss`
  sends that in place of its own, with the cookie. Both go to the host that
  set the challenge and to no other: not to the hosts that scripts are
  loaded from, and not to the API hosts that are followed.
- Neither is kept. A snapshot holds what the site sent, and that a clearance
  was passed on, which the report notes.
- `zss` takes on nothing else of a browser. A site that tells a browser by
  more than its cookie and its User-Agent, such as by how its connection is
  made, answers with a challenge again, and the report says that the
  clearance was not taken. You are then asked again, up to three times, in
  case it was the wrong one.
- You are asked when the scans are over, about one site at a time. That needs
  a terminal, so `--clearance` is a usage error without one. Like
  `--browser`, it is refused with `--replay`, which makes no requests.
- A clearance lasts as long as the site lets it, often half an hour.

A site that tells a browser by more than that does not take a clearance from
`zss`. For those, `--browser` has a browser of yours open the page. You get
past the challenge in it, and `zss` reads from the browser what the page
sent:

```
# where the browser is
chrome --remote-debugging-port=9222 --user-data-dir=/tmp/zss-browser
ssh -R 9222:localhost:9222 that-machine    # when zss runs on another machine

# where zss runs
$ zss example.com --browser 127.0.0.1:9222
example.com: Cloudflare answered with a challenge that only a browser gets past.
  The browser at 127.0.0.1:9222 opens the page. Get past the challenge there if one shows: zss goes on when the page has come, and waits 5 minutes for it.
  the page was read from the browser
```

- It works with Chrome and the browsers built on it, which answer at that
  port when they are started with `--remote-debugging-port`. Chrome wants a
  profile directory of its own for that, which `--user-data-dir` gives it.
- `zss` opens a tab of its own, reads what the network brought to that tab,
  and closes it: every response on the way to the page with its headers, the
  page, and the scripts that the page loaded. It looks at no other tab and
  runs nothing in the page.
- Often no challenge shows at all, because the page is asked for by a browser
  at your own address. When one shows, `zss` waits five minutes for the page
  behind it.
- The page and its scripts are then the browser's. The certificate, what the
  DNS says, and with `--follow-apis` and `--deep` the other requests are
  still `zss`'s own, from its own machine, and a site behind a challenge may
  answer those with the challenge. The report notes that the page was read
  from a browser, and a snapshot keeps it.
- Only a site that answered with a challenge is opened in the browser. With
  `--clearance` as well, you are asked for the clearance first, and the
  browser opens what that did not get past.
- Whoever reaches that port has the browser in hand: its tabs, and what its
  profile is signed in to. Leave it on `localhost`, where Chrome puts it,
  forward it over SSH and no other way, use a profile with nothing in it,
  and close the browser when you are done.
- `zss` does nothing to keep a site from noticing that the tab is being read.
  A site that turns such a browser away stays unread, and the report stays
  as it was.
- Where a site sent the browser on to a private address, the page is not
  taken, as with a redirect that `zss` follows itself (see
  [Private addresses](#private-addresses)).

#### Step by step: `zss` on a server, Chrome on Windows

Both ways need a browser, and a server has none. These steps use the Chrome
of a Windows computer for a `zss` that runs on a server reached over SSH,
written here as `you@your-server`. Where SSH does not answer on port 22
there, add `-p` and the port to each `ssh` line. Each way starts a second
Chrome with a profile of its own, so the Chrome you use every day, and what
it is signed in to, is left alone.

With `--clearance`:

1. In PowerShell, open the connection and leave it open. With `-D`, a
   browser can reach sites through the server, so that the clearance is got
   from the server's address:

   ```
   ssh -D 1080 you@your-server
   ```

2. Press Win+R and run this. A Chrome with nothing in it opens, which
   reaches every site through the server:

   ```
   chrome --proxy-server="socks5://127.0.0.1:1080" --user-data-dir="%TEMP%\zss-proxy"
   ```

3. In the PowerShell window, which is now a shell on the server:

   ```
   zss example.com --clearance
   ```

4. When `zss` pauses, open the address it names in that Chrome, and get past
   the challenge.
5. Press F12. Under Application, then Cookies, then the site, copy the value
   of `cf_clearance`. Under Console, type `navigator.userAgent` and copy
   what stands between the quotes.
6. Give both to `zss` where it asks.

With `--browser`:

1. Press Win+R and run:

   ```
   chrome --remote-debugging-port=9222 --user-data-dir="%TEMP%\zss-browser"
   ```

2. In the Chrome that opens, go to `http://127.0.0.1:9222/json/version`. A
   few lines of JSON say that the port is open.
3. In PowerShell, open the connection and leave it open. With `-R`, port
   9222 on the server leads to that Chrome:

   ```
   ssh -R 9222:127.0.0.1:9222 you@your-server
   ```

4. In that window, which is now a shell on the server:

   ```
   curl -s 127.0.0.1:9222/json/version    # the same JSON, now from the server
   zss example.com --browser 127.0.0.1:9222
   ```

   A tab opens in that Chrome by itself. Get past the challenge there if one
   shows, and `zss` reads the page and closes the tab.

- Where Win+R finds no `chrome`, give the whole path in its place, which is
  mostly `"C:\Program Files\Google\Chrome\Application\chrome.exe"`.
- Where step 2 of `--browser` shows no JSON, close every window of that
  second Chrome and start it again: a Chrome that already runs with a
  profile opens a new window in it and leaves the options aside.
- `127.0.0.1` is written out on the Windows side because `localhost` can
  stand for the IPv6 address there, where Chrome may not listen.
- The port on the server is open on the server alone (`127.0.0.1`), so
  nobody reaches the browser through it from outside. Whoever has a shell on
  the server does, for as long as the connection is open.
- When you are done, close the second Chrome and the connection. The folders
  `zss-proxy` and `zss-browser` in `%TEMP%` can be deleted.
- On macOS and Linux the steps are the same. Chrome is started from a
  terminal there, as `/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome`
  or `google-chrome`, with a directory such as `/tmp/zss-browser`.

## Confidence

Every rule carries a weight: how sure that observation alone makes the
detection. `Server: nginx` is worth 99%; an empty `<div id="root">`, which
React templates start from but others use too, is worth 35%.

- Observations of **the same kind** do not add up. A CDN that names itself in
  three headers has said one thing three times, so the strongest counts. The
  same goes for a library that shows in its code in five ways.
- Observations of **different kinds** corroborate each other: a cookie worth
  60% and a meta tag worth 90% make 96%, the chance that at least one is right.
- A technology **implies** others: Next.js means React, WordPress means PHP.
  What is implied is at least as likely as what implies it.
- A technology can **take over** evidence it explains better. ASP.NET Core
  behind IIS sends headers that say only "ASP.NET"; when ASP.NET Core is at
  least as likely as ASP.NET, in the whole percent that are shown, ASP.NET is
  not listed beside it. Nothing counts as implied by a technology that was
  taken over.
- Nothing reaches 100%.

Technologies below `--min-confidence` are left out, and the card says how many
were. `--explain` shows what each detection rests on:

```
$ zss jquery.com --explain
╭─ jquery.com ─────────────────────────────────────────────────────── 4 found ─╮
│ Page      https://jquery.com/                                                │
│           200 OK, 3 scripts read                                             │
│ Frontend  jQuery 4.1.0   ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
│             script https://code.jquery.com/jquery-4.1.0.min.js               │
│             code in jquery-4.1.0.min.js: jQuery v4.1.0 | (c)                 │
│ Backend   PHP 8.4.29     ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
│             header x-powered-by: PHP/8.4.29                                  │
│             implied by WordPress                                             │
│ CMS       WordPress 7.1  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
│             meta generator: WordPress 7.1                                    │
│             header link: <https://jquery.com/wp-json/>; rel="https://api.w.… │
│             html /wp-content/themes/                                         │
│ CDN       Cloudflare     ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%                           │
│             header cf-ray: a6e8ff9b8dc50706-HEL                              │
│             header cf-cache-status: HIT                                      │
│             header server: cloudflare                                        │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## Rules

What `zss` knows is written as data, in the TOML files of [`rules/`](rules),
one file per category. They are built into the program. A technology looks
like this:

```toml
[[tech]]
name = "WordPress"
category = "cms"
implies = ["PHP"]
signals = [
  { where = "meta", name = "generator", pattern = '^WordPress(?: (?<version>\d+\.\d+(?:\.\d+)?(?:-[0-9a-z.-]+)?))?', weight = 0.99 },
  { where = "html", pattern = '/wp-(?:content/(?:themes|plugins|mu-plugins|cache)|includes)/', weight = 0.9 },
  # A picture kept by WordPress may be shown on any page, of another
  # site too.
  { where = "html", pattern = '/wp-content/uploads/', weight = 0.3 },
  { where = "header", name = "link", pattern = 'rel="https://api\.w\.org/"', weight = 0.95 },
  { where = "header", name = "x-pingback", pattern = '/xmlrpc\.php$', weight = 0.8 },
  { where = "cookie", pattern = '^wordpress_|^wp-settings-', weight = 0.95 },
]
```

| Field | Meaning |
|---|---|
| `name` | What the technology is called in the results |
| `category` | `frontend`, `backend`, `cms`, `generator`, `build`, `server`, `hosting` or `cdn` |
| `implies` | Technologies in use wherever this one is. Optional |
| `excludes` | Technologies whose evidence this one explains better; each is dropped when this one is at least as likely, in the whole percent that are shown, and then implies nothing either. Two may exclude each other: the likelier stays, and of two as likely as each other, the one written first. Optional |
| `signals` | The observations that point to it. A technology without any can only be implied |

Each signal says where to look, what for, and how much finding it is worth:

| `where` | What `pattern` is matched against |
|---|---|
| `header` | The value of the response header called `name`, in the page's response or a redirect's, and with `--deep` in the answer for a missing page |
| `cookie` | The name of a cookie that was set |
| `html` | The page's HTML, as text |
| `meta` | The content of the `<meta>` tag called `name` |
| `script` | The address of a script the page loads |
| `code` | The code of a script the page loads, or of one written into the page |
| `certificate-issuer` | The issuer of the server's certificate, as a distinguished name |
| `error-page` | The body of a response with an error status (400 and above): the page itself when it is one, and with `--deep` the answers for missing pages |
| `host` | The name of the host that sent the page, and each name the DNS says it is an alias for |
| `name-server` | The name of a name server of the site's domain |
| `reverse-dns` | A name the DNS gives the address the page came from |

- `pattern` is a [regular expression](https://docs.rs/regex/latest/regex/#syntax)
  that has to match somewhere in the text. Case is ignored, except in `code`.
  A `header` or `meta` signal may leave it out, and then matches when the
  header or tag is there at all.
- A group named `version` captures the version: `nginx/(?<version>[\d.]+)`.
  No other group may capture, so the rest are written `(?:…)`.
- `weight` is how sure the observation alone makes the detection, above 0 and
  below 1. See [Confidence](#confidence) for how weights combine.
- TOML's single-quoted strings take a pattern as it is, with no escaping. A
  pattern with a `'` in it goes between `'''` and `'''`.

What makes a signal a good one:

- Signals of the same `where` are alternatives, and only the strongest that
  matches counts. Put a fact under one `where`, not the same fact under two.
- A weight is how often the observation is right. Text in a page's HTML is
  also found on pages that only write about the technology, so it is worth
  less than a header only the technology's server sends.
- A pattern for `code` should look for what survives bundling and minifying:
  text inside strings, property names, licence comments. Minifiers choose
  their own quotes, so a string may sit between `"`, `'` or backticks.
- A pattern for `error-page` should be what the technology says when nobody
  has written an error page for it: the wording and markup of its default.
  Short answers such as `{"detail":"Not Found"}` are common words, so match
  the whole body (`^\s*…\s*$`) and give them less weight.
- `host`, `name-server` and `reverse-dns` are matched against one name at a
  time, in lower case and without a final dot. Tie the pattern to the end of
  the name and to the start of a label, as in `(?:^|\.)github\.io$`, or
  `mygithub.io` and `github.io.example.com` match too. The three are one
  kind of evidence between them, so the strongest of them counts.
- A `name-server` signal is for name servers that come with the hosting and
  with nothing else. Those of a company that keeps anybody's DNS say nothing
  of where a site is.

### Rules of your own

`--rules my-rules.toml` reads more technologies from a file in the same form,
on top of the built-in ones. They may imply and exclude built-in technologies.
A technology with the name of a built-in one takes its place, signals and all,
which is how a built-in rule is changed without rebuilding.

The rules are checked before anything is scanned. A file that does not hold up
is a usage error that says where:

```
$ zss example.com --rules my-rules.toml
error: my-rules.toml: technology "Widget": signal 2: `weight` must be above 0 and below 1, and is 1.5
```

A pattern may take up to 2 MiB of memory once it is made ready for matching,
and the patterns of all rules together 256 MiB, which is far more than rules
need. It is a class of characters repeated many times that goes beyond that:
`\w{200}` is seven characters and asks for six megabytes. So a rules file from
someone else can be refused, and cannot take the memory of your machine.

## Snapshots

`zss` works in two steps that do not mix: it collects what a site sends, and
then judges it by the rules. `--save-snapshots` keeps the first step in a file,
and `--replay` runs the second step on such files, without any request being
made.

```
zss -f sites.txt --save-snapshots kept     # scan, and keep what was seen
zss --replay kept                          # every snapshot in the directory
zss --replay kept/github.com.json -e       # one of them
zss --replay kept --rules my-rules.toml    # how would these rules have done?
```

That makes it quick to work on a rule: save the sites it is about once, then
replay them after each change. Replaying the 46 snapshots of a run takes well
under a second. A directory of snapshots of sites whose stack you know also
shows what a change to the rules breaks: [`--score`](#accuracy) sets a replay
against what you know.

- A snapshot is written for each target that was scanned, to
  `<target>.json` in the directory, which is made if it is not there. Bytes
  that are not a letter, a digit, `.`, `-` or `_` are written as `%XX`, so
  `example.com:8443/app` goes to `example.com%3A8443%2Fapp.json`. Scanning a
  target again replaces its file.
- The files are for you alone (mode 600), and so is the directory when `zss`
  makes it. A snapshot is written to a new file of its own first and then put
  in its place, so that a run that is cut short leaves no half of one, and so
  that nothing left in the directory by someone else is written through.
- A snapshot holds everything the server sent: every response's headers,
  **including the cookies it set**, the page, the scripts that were read, and
  the certificate's details. With `--follow-apis` it holds the same for each
  host that was followed, and with `--deep` the answers for the missing
  pages. It also holds what the DNS said, unless that was not asked. Treat a
  snapshot of a private site like the site itself.
- What is kept of a page or a script is text. Bytes that are not UTF-8 are
  kept as `�`, and so are control characters other than tabs, line ends and
  page breaks.
- Most snapshots are under a megabyte. A site with large scripts comes to
  several, and the limits on what is read put the ceiling near 20 MiB for
  what sites ordinarily send; a site that sends megabytes of what is not
  text can come to three times that. A snapshot of more than 64 MiB is not
  written, since none that large is read back, and is reported as one that
  could not be saved.
- The file is JSON and says which layout it is in (`"format": 1`). A snapshot
  can be written by hand, or cut down to what a test needs. A byte order mark
  at its start, which some editors add, is passed over.
- `--replay` takes snapshot files and directories, and in a directory reads
  the `.json` files. `--min-confidence`, `--explain`, `--output` and `--rules`
  apply as they do to a scan; the options about requests have nothing to act
  on.
- A replay shows the API hosts that were followed when the snapshot was taken,
  and the missing pages that were asked for. It cannot ask for more, which is
  why `--follow-apis` and `--deep` are refused with `--replay`: to see the
  hosts of a site or its error pages, scan it with those options.
- A replay goes by what the DNS said when the snapshot was taken, and cannot
  leave it out afterwards: `--no-dns` is refused with `--replay` as well. A
  snapshot from before zss asked the DNS holds none of that and is read as
  before; scan the site again to have it.
- A snapshot taken with `--insecure` says that no certificate was verified,
  and its replay carries the same note as the scan did.
- A replayed report is the report the scan gave, as long as the rules are the
  same: the certificate's `days_left`, for one, is as it was on the day of the
  scan.

## Accuracy

A scan gives an informed guess, and how good the guesses are shows only on
sites whose stack is known some other way. `--score` takes a file that says
what sites run on, sets the results against it, and prints a scorecard in
place of the reports:

```toml
# known.toml
[[site]]
target = "httpbin.org"
runs = ["Flask", "Python"]
not = ["Django"]

[[site]]
target = "nginx.org"
runs = ["nginx"]
unseen = ["PHP"]
```

```
$ zss --score known.toml --deep
TECHNOLOGY  KNOWN  FOUND  MISSED  UNSEEN  WRONG  UNLISTED
React           0      0       -       -      -         1
jQuery          0      0       -       -      -         1
PHP             1      0       -       1      -         -
Flask           1      1       -       -      -         -
Python          1      1       -       -      -         -
nginx           1      1       -       -      -         -

2 of 2 sites in known.toml scored
3 of 4 known technologies found (75%)
0 that should show were missed, and 1 was out of sight as marked
0 of 1 known not to be there were found
2 were found that the file says nothing about (--explain lists them)
```

Each `[[site]]` has a `target`, written as on the command line, and up to
three lists of technologies, by the names the [rules](#rules) give them:

| List | What it says of the site | When a scan finds it | When a scan does not |
|---|---|---|---|
| `runs` | It runs on this, and shows it | found | **missed** |
| `unseen` | It runs on this, and nothing it sends says so | now seen | unseen |
| `not` | It does not run on this | **wrong** | nothing to report |

What a scan finds that is in none of the lists is *unlisted*: the file says
nothing of it, so it counts neither way.

- `unseen` is for what you know is there and a scan cannot be expected to
  find: a backend behind a CDN, a framework that leaves no mark. It counts as
  not found in the percentage, which is of everything known. It is kept apart
  from `missed` so that the scorecard shows what has changed and not what was
  never there to see. When a scan does find one, the scorecard says so, and
  the entry belongs under `runs` from then on.
- `not` is where a mistake shows. Good entries are what the site could be
  taken for: the other frameworks, on a page built with one of them; the
  other CMSs, on a site built with one.
- Every name has to be one the rules describe, spelt as they spell it. The
  file is checked before anything is scanned, and one that does not hold up
  is a usage error that says where:
  `known.toml: site "nginx.org": "Nginx" is not a technology the rules describe (they have "nginx")`.
- A technology is found when the report has it, at the site or at a host
  followed from it, and at `--min-confidence` or above.
- A result is scored against the site with the same target. Results of sites
  the file does not name are counted and left alone, and so are sites of the
  file that were not asked for.
- A site is scored once. When there are several results of it, as when a
  target is listed twice or a snapshot is replayed twice, the first counts
  and the rest are counted and left out.
- A result that is an error is listed with its reason, whether the file
  names its target or not: a site that could not be scanned, a file that is
  no snapshot.
- Without targets, the sites of the file are what is scanned. With
  `--replay`, saved snapshots are scored, and nothing is requested.

After the tallies come the findings that call for a look, one to a row:

```
RESULT  TARGET                TECHNOLOGY     CONFIDENCE
missed  www.mkdocs.org        MkDocs
wrong   ci-builds.apache.org  WordPress      90%
wrong   wordpress.com         Ruby on Rails  90%
```

`--explain` adds the evidence behind each, and lists what is unseen and
unlisted as well. `-o json` gives the whole scorecard, with every finding at
every site.

`zss` exits with 1 when something was missed or wrong, so a scorecard can
guard a change to the rules:

```
zss --score known.toml --deep --follow-apis --save-snapshots kept   # once
zss --score known.toml --replay kept                                # after each change
```

Take the snapshots with the options you mean to score. What a site shows only
at its API or in its error page is in a snapshot only if `--follow-apis` or
`--deep` put it there.

### The sites zss is scored on

[`accuracy/known.toml`](accuracy/known.toml) is such a file for `zss` itself:
120 sites whose stack is public knowledge. Most are the sites of frameworks,
generators and servers, which are built with what they are about; the rest
are applications whose makers have said what they run on. The rows above are
from its first run, and the rules are better for it: a page that showed a
picture kept by WordPress was taken for WordPress, "the page you were looking
for doesn't exist" for a Rails application, and an error tracker that knows
the words of React's messages for React.

With `--deep` and `--follow-apis`, 230 of the 276 technologies those sites are
known to run on are found (83%), and none of the 440 they are known not to
run on. The 46 that are not found are marked `unseen`, and say more about
what can be seen from outside than the percentage does: GitHub's Rails,
Stack Overflow's ASP.NET Core and python.org's Django leave no mark on what
they send.

The figures are for these sites. They are well known and well kept, and the
file was written by reading what a scan found as much as by knowing
beforehand, so sites at large will do worse.

The snapshots the figures come from are not part of the project: they hold
what the sites sent, which is theirs. `accuracy/snapshots/` is where to keep
your own, and git ignores it:

```
zss --score accuracy/known.toml --deep --follow-apis --timeout 20 --save-snapshots accuracy/snapshots
zss --score accuracy/known.toml --replay accuracy/snapshots
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every target was scanned |
| 1 | At least one target could not be scanned |
| 2 | Usage error, or the results or a snapshot could not be written |

A page that answers with an error status, such as 403 or 404, counts as
scanned. Its report carries a note, because what was examined is the error
page, which may come from a firewall or CDN in front of the site. When it is
a challenge that Cloudflare sets for browsers, the note says so: `zss` runs
no script and does not get past one, so the site behind it was not reached.

An API host that could not be reached does not change the exit code: the
target was scanned, and the card says what became of the host. The same goes
for a missing page that got no answer.

With `--score`, `zss` also exits with 1 when a technology that should show
was missed, or one was found where it is known not to be. A file that does
not hold up, or one that names none of the sites in the results, is a usage
error.

An unusable target on the command line is a usage error. An unusable line in a
targets file becomes an `error` result, and the rest of the file is still
scanned.

With `--replay`, a file that is not a snapshot becomes an `error` result in the
same way, and the others are still replayed. So does a file in a directory
that cannot be read. A path on the command line that cannot be read, or a
directory with no snapshots in it, is a usage error.

When a snapshot cannot be saved, the scan it belongs to still counts: its
report carries a note with the reason, the results are printed, and `zss` then
exits with 2, naming one such snapshot and the reason, since a scorecard
shows no notes.

## Output formats

- **`card`** (default): one bordered card per target, sized to the terminal
  (40 to 80 columns). Colour is used only when writing to a terminal and is
  turned off by setting `NO_COLOR`.
- **`table`**: one row per technology, plus a row for each note, for each
  target with nothing recognised, and for each target that could not be
  scanned. When API hosts were followed, a `VIA` column names the host a row
  is about; it is empty on the rows about the site itself.
- **`json`**: an array with one object per target, holding everything the scan
  found: the addresses requested and reached, the status, how many scripts the
  page lists and how many were read, every technology with its evidence, the
  certificate, and under `dns` what the DNS said: the `aliases`, the
  `name_servers`, the names of the address (`reverse`), and in `failed` why
  some of it is missing when it is; `dns` is `null` when nothing was asked.
  With `--follow-apis`, `apis` is an array with the same for
  each host that was followed, and where the host is named (`named_in`);
  without it, `apis` is `null`. With `--deep`, `probes` lists the missing
  pages that were asked for, for the site and for each followed host: the
  address, the path it was asked under (`under`), where that path is named,
  and the status or the error that came back; without it, `probes` is `null`.

With `--score`, a [scorecard](#accuracy) is printed in place of the reports:
as text for `card` and `table`, and as one JSON object for `json`.

Cards, tables and scorecards replace control characters and text-direction
marks in anything the server sent with `�`, so a site cannot write escape
sequences to your terminal or forge extra rows. Characters that take up no
room are dropped past the first few in a row, so that megabytes of them
cannot hide in one line. Error messages are treated the same, since they may
quote a rules file or a snapshot that someone else wrote. JSON keeps the
original text, with those characters written as `\u` escapes: it reads back
as what the site sent, and can be looked at in a terminal as it is.

## Limitations

- Only what is visible in one page load is seen. A backend that sets no
  telling header or cookie is not found, which is common behind a CDN.
  `--follow-apis` finds some of those, when the backend is on a host of its
  own that the page's code names, and `--deep` some more, when the backend
  answers a missing page in its own words.
- An API host is found only if its address is written out in the page or in a
  script that was read. One that is put together as the code runs, or named
  only in a script past the first 16, is missed.
- A host under the site's domain is not always the site's backend. On the
  domain of a large company it may belong to another product; the card says
  which file names it.
- Only the front page of an API host is requested, and with `--deep` one
  missing page, so a backend that shows itself only where its API answers is
  not found there.
- An error page says what answered that request. Behind a CDN, a gateway or a
  firewall that may be the thing in front and not the application: a site
  that refuses everything unknown at its edge shows the edge. A site with an
  error page of its own shows nothing more.
- An API under a path is asked only where the code that was read names it, or
  at `/api`. One under any other name is missed.
- A short error page proves less than a header does. Go's `404 page not
  found` is also what Traefik and other programs written in Go answer, so it
  says Go and is given 60%.
- Scripts are read, not run. What a page loads only once its code runs (most of
  a large application, and everything on a page that starts from a loader
  script) is not seen, nor is anything past the first 16 scripts.
- A library found in a script says the page loads it, not how much of the site
  is built with it. A feedback widget made with React shows as React;
  `--explain` names the file it was found in.
- Code is recognised for React, Vue.js, Angular, AngularJS, Svelte, jQuery and
  Alpine.js, and for the build tools webpack, Vite, Turbopack, Parcel and
  Rspack. Other libraries are found only by what the page or the server says.
- Rspack imitates webpack's output, so many sites built with it show as
  webpack.
- Remix is recognised as it was when it was built on React. Remix 3, which
  is not, goes unseen.
- A version read from code is the version of that library. From a licence
  comment it is exact; Svelte gives only its major version.
- Text is matched wherever it appears, so a page that merely writes about a
  technology can look like one that uses it. The weights allow for this.
- Some sites answer anything that is not a browser with an error page or a
  challenge. The card shows the status; `--user-agent` sends a different
  identity.
- Where a site is kept shows in the DNS only when whoever keeps it names
  things after itself. A server whose address has no name, or one its tenant
  chose, shows nothing, and neither does a platform that a site is pointed at
  by address. A CDN in front hides what is behind it here as elsewhere: the
  address and the alias are the CDN's.
- What an address is called is up to whoever holds the address, and what a
  host is an alias for is up to the site. Neither is checked against
  anything.
- Certificates are checked against the system's trust store.
- About 100 technologies are known.

## Development

```
cargo test
cargo clippy --all-targets
```

The tests start local web servers, and a local name server for what is asked
of the DNS, and need no network access.

The built-in rules are the files in [`rules/`](rules). They are compiled into
the binary, so a change to them takes a rebuild, and `cargo test` checks that
they still hold up. To try a change first, pass the edited file with `--rules`
and replay some snapshots.

`cargo test` also checks that [`accuracy/known.toml`](accuracy/known.toml)
names only technologies the rules describe. Whether the rules still find
them takes snapshots of the sites, which are yours to take: see
[The sites zss is scored on](#the-sites-zss-is-scored-on).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
