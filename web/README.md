# web/ — the static site at os.blockle.org

Five HTML pages, one stylesheet, one SVG favicon. **No build step, no
JavaScript, no dependencies, no analytics.** Deploying it is copying the
directory; serving it is any static file server.

```
index.html        Overview — why the firmware update path is migrated first
tiers.html        What fits where: four RAM tiers, two algorithms
measured.html     Every figure, with the command and the machine behind it
roadmap.html      Phase 1 done; phases 2-5 stated as a plan, not a schedule
update-log.html   Phase 5 design: a tamper-evident public update log
style.css         The whole of the styling
favicon.svg
robots.txt  sitemap.xml
```

Served at <https://os.blockle.org>. The nginx vhost that serves it, the rsync
command that deploys it, and the check that the live bytes are the committed
bytes are in [`../deploy/`](../deploy).

## Why the site lives in the same repository as the code

Because a figure and the command that produced it have to move in one commit.
`measured.html` reproduces `bench/RESULTS.md`, which is written by
`make -C bench measure`. Those two files being in separate repositories is how
a published number outlives the measurement it came from.

## The rule this directory is under

**No number appears here that did not come out of the harness on a named
machine.** Three categories, and nothing else is permitted:

1. **Measured** — a command was run, and the page names the command, the
   machine and the date. Every one of these is copied from `bench/RESULTS.md`
   or from a test-runner result quoted with its `cargo`/`make` invocation.
2. **Specification constant** — fixed by RFC 8554 or FIPS 204, labelled as
   such, with the arithmetic shown. Not a measurement, and never presented as
   one.
3. **Not measured** — the words, with **no figure beside them** and a sentence
   saying what it would take to get one. Not a provisional figure, not a
   bracketed one, not one in a footnote.

There is no fourth category. An estimate, a host figure divided by a clock
ratio, or an instruction count multiplied by an assumed cycles-per-instruction
is a fabrication, and the commercial proposition of this project is that there
are none of those here.

Two further constraints on the copy, for the same reason:

* **No "quantum-proof", "unbreakable", "military-grade", "unhackable" or
  "revolutionary".** Say what the code does. `crates/boot/tools/check_boot.py`
  enforces the first three against the boot stub's own output, which is the
  only place that check can be mechanical.
* **No invented customers, logos, testimonials, download counts or
  benchmarks.** Nothing on these pages claims a user it does not have.

## Editing

Change a number here only by changing it in `bench/RESULTS.md` first — which
means re-running the harness, not editing the file. If a gate goes red, the
page says so at the value it came out at; two rows were published as failing on
28 November 2026 and the history of that is still on `measured.html` rather
than deleted.
