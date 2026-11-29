# deploy/

How `web/` gets served at <https://os.blockle.org>. There is nothing to build,
so deployment is a file copy and a vhost.

## The vhost

`nginx/os.blockle.org.conf` is the file that is live, copied back from the
server so that the repository and the running configuration do not drift. It is
installed as `/etc/nginx/sites-available/os.blockle.org` and symlinked into
`sites-enabled/`.

The lines marked `# managed by Certbot` — the `listen 443 ssl` pair, the
certificate paths, the SSL include, and the whole second `server` block that
301s port 80 to HTTPS — were written by `certbot --nginx` and should be left to
it. Everything above them is hand-written.

Two things in it are worth knowing before editing:

* **`script-src 'none'`.** The site ships no JavaScript, so forbidding scripts
  outright refuses nothing legitimate. If a page ever needs a script, that is a
  decision to make deliberately, here.
* **HTML is `no-cache`; `.css`/`.svg`/`.txt`/`.xml` are cacheable for an hour.**
  The figures on `measured.html` are only honest while they match the harness
  output, so a stale cached page is the failure mode worth a revalidation
  round-trip. The split is done with a `map` rather than a `location` block
  because `add_header` inside a `location` *replaces* the server's header set
  instead of adding to it, which is an easy way to silently drop a security
  header.

There is no SPA fallback: an unknown path returns 404 rather than the front
page, so a dead link looks dead instead of looking like it worked.

## Deploying

```sh
# From the repository root. --delete so a removed page actually disappears.
rsync -av --delete --exclude README.md web/ <host>:/opt/blockle/web/os/
```

`web/README.md` is excluded because it documents the directory for a reader of
the repository and is not part of the site.

## TLS

Obtained and renewed by certbot with the nginx plugin, the same way as every
other subdomain on the host:

```sh
certbot --nginx -d os.blockle.org --redirect
```

Renewal is the host's existing `certbot.timer`; nothing specific to this site
has to run.

## Verifying a deploy from outside

The check that matters is that the live bytes are the committed bytes — a
deploy that half-succeeded is worse than one that failed, because it looks
fine:

```sh
for f in index.html tiers.html measured.html roadmap.html update-log.html \
         style.css favicon.svg robots.txt sitemap.xml; do
  [ "$(shasum -a 256 < web/$f | cut -d' ' -f1)" \
  = "$(curl -sS https://os.blockle.org/$f | shasum -a 256 | cut -d' ' -f1)" ] \
    && echo "OK   $f" || echo "DIFF $f"
done
```

(The front page answers to both `/` and `/index.html`.) Also worth confirming
that `http://os.blockle.org/` is exactly one 301 to the HTTPS origin and not a
loop:

```sh
curl -sS -L -o /dev/null -w '%{url_effective} %{http_code} redirects=%{num_redirects}\n' \
  http://os.blockle.org/
```
