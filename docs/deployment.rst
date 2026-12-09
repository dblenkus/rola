==========
Deployment
==========

``compose.production.yaml`` runs Rola on one server behind a TLS terminator.
This page describes the services, their configuration, what the TLS
terminator must do, and how to start, upgrade and maintain the stack.
``compose.tunnel.yaml`` puts a Cloudflare Tunnel in the terminator's place;
see `Cloudflare Tunnel`_. The one-off move of the data from the previous
deployment is in :doc:`transfer`.

Run every command on this page from the repository root. The server's
``.env`` sets ``COMPOSE_FILE=compose.production.yaml`` (see `Configuration`_),
or both files for `Cloudflare Tunnel`_, so every ``docker compose`` command
run there uses the production stack.

The production file names its Compose project ``rola-production``, so its
volumes are ``rola-production_db``, ``rola-production_media`` and
``rola-production_static``. ``compose.yaml`` names the development project
``rola-development``: a command that uses it, for example one run from a
subdirectory of the checkout, acts on that separate project, and neither
replaces the production containers nor deletes their volumes.

Services
========

``db``
   PostgreSQL 18, with its data in the ``db`` volume.

``migrate``
   A one-off service that runs ``migrate --noinput``, ``createcachetable``
   and ``collectstatic --noinput``, then exits. It is the release command:
   an upgrade runs it with ``docker compose run --rm migrate`` while the
   previous backend still serves requests (see `Upgrades`_). Every ``docker
   compose up`` runs it again, and the backend starts only after it
   succeeds.

``backend``
   Gunicorn serving Django as uid 1000, with ``WEB_CONCURRENCY`` synchronous
   workers, 2 by default. Its health check runs ``readinesscheck``, which
   fails while the database or the ``rola_cache`` table is unavailable. It
   publishes no port.

``frontend``
   nginx as uid 101, published on ``127.0.0.1:8080`` unless
   ``compose.tunnel.yaml`` is used. It serves the built frontend with its
   service worker (see `Releases and the service worker`_), ``/media/``
   from the ``media`` volume and ``/static2/``
   from the ``static`` volume, and passes ``/api`` and ``/django-admin`` to
   the backend at ``ROLA_BACKEND_ADDRESS``, ``backend:8000`` by default. It
   looks up the backend's address again every 10 seconds, so it keeps
   working when the backend container is recreated. It waits up to 120
   seconds for the backend's response and keeps up to 4 GiB of a response
   in a temporary file in its container; see `Contest downloads`_.

``tunnel``
   Only with ``compose.tunnel.yaml``: cloudflared as uid 65532, which
   connects out to Cloudflare and passes visitors' requests to the frontend.
   Its health check fails while it has no connection to Cloudflare. See
   `Cloudflare Tunnel`_.

The images are built on the server from the checked-out revision; no image is
published to a registry.

``ROLA_BACKEND_ADDRESS`` is a variable of the frontend container, not of
``.env``, and Compose sets none: the image's default names the ``backend``
service. Set it, as ``host:port``, only where the frontend runs without
Compose, for example to ``127.0.0.1:8000`` when the two containers share a
network namespace, as the containers of an Amazon ECS task do. Give an IP
address there, not ``localhost``: nginx looks a name up through Docker's DNS
server at ``127.0.0.11``, which exists only on a Compose network. The
container writes its nginx configuration into ``/etc/nginx/conf.d`` when it
starts, so that directory must be writable. On a read-only root file system
the container exits with status 1 before nginx starts, unless a writable
volume is mounted at that directory. Where the directory is only not
writable for the container's user, for example when the container runs as
another uid, the configuration keeps the default address, and the container
exits with status 1 unless ``ROLA_BACKEND_ADDRESS`` is that default. An
empty ``ROLA_BACKEND_ADDRESS`` also stops the container.

Configuration
=============

Copy ``.env.example`` to ``.env``, fill it in, and keep it out of Git. Keep
its ``COMPOSE_FILE`` line, which selects the production Compose file, or
use the one for `Cloudflare Tunnel`_.
Compose refuses to start while a value it requires is missing, and the
settings refuse to load while one they require is missing. The Compose file
itself sets ``ROLA_DEBUG=false``, ``ROLA_TRUST_PROXY=true`` and
``ROLA_POSTGRESQL_HOST=db``. Booleans take ``true``, ``false``, ``1``,
``0``, ``yes``, ``no``, ``on`` or ``off``; an empty or other value stops the
backend. Compose expands ``$NAME`` in unquoted and double-quoted values and
only warns when ``NAME`` is unset, so put a value that contains ``$``, such
as a secret key or a password, in single quotes.

.. list-table:: Required variables
   :header-rows: 1
   :widths: 35 20 45

   * - Variable
     - Required
     - Purpose
   * - ``ROLA_SECRET_KEY``
     - always
     - Django's signing key. Changing it invalidates outstanding activation
       and password-reset links and Django admin sessions. Links from the
       previous deployment do not work either way; see :doc:`transfer`.
   * - ``ALLOWED_HOSTS``
     - always
     - Comma-separated host names that the deployment answers to: the main
       site's, and those of the additional sites (see `Additional host
       names`_).
   * - ``ROLA_FRONTEND_URL``
     - always
     - The main site's absolute ``https://`` address, used in the links of
       emails sent from the main site's host names and about its contests.
       An additional site's emails link to the same address with the site's
       host name instead, keeping the scheme, port and path. The backend
       refuses anything but an absolute http or https URL.
   * - ``ROLA_POSTGRESQL_PASSWORD``
     - always
     - The database password; the ``db`` service is initialized with it.
   * - ``ROLA_NUM_PROXIES``
     - always
     - The number of proxies in front of Gunicorn, 2 in the standard setup.
       See `Client addresses`_.
   * - ``VITE_SENTRY_DSN``
     - always
     - The Sentry DSN for frontend error reports, built into the frontend.
   * - ``TUNNEL_TOKEN``
     - with ``compose.tunnel.yaml``
     - The Cloudflare Tunnel's token. See `Cloudflare Tunnel`_.
   * - ``ROLA_DEFAULT_FROM_EMAIL``
     - when ``ROLA_USE_SES`` is on
     - The sender of emails. SES rejects Django's default sender.
   * - ``ROLA_SES_ACCESS_KEY_ID``, ``ROLA_SES_SECRET_ACCESS_KEY``
     - when ``ROLA_USE_SES`` is on
     - The SES SMTP credentials.
   * - ``ROLA_AWS_REGION_NAME``
     - when ``ROLA_USE_S3`` is on
     - The buckets' region. Media URLs are signed with SigV4 for this region.
   * - ``ROLA_AWS_MEDIA_STORAGE_BUCKET_NAME``
     - when ``ROLA_USE_S3`` is on
     - The private bucket for uploaded photographs. See `Maintenance`_.
   * - ``ROLA_AWS_STATIC_STORAGE_BUCKET_NAME``
     - optional with ``ROLA_USE_S3``
     - The bucket for collected static files, which must be publicly
       readable. Unset or empty, the static files stay in the ``static``
       volume, which nginx serves under ``/static2/``. See `Maintenance`_.

``.env.example`` describes the optional variables: ``WEB_CONCURRENCY``,
``ROLA_APP_NAME``, ``ROLA_CSRF_TRUSTED_ORIGINS``,
``ROLA_USE_X_FORWARDED_HOST``, the SMTP host and port, and the S3 credentials
and endpoint.

Without ``ROLA_USE_SES``, the backend discards all email, so nobody can
activate an account or reset a password, and ``check --deploy`` reports
``mail.E001``.

``VITE_SENTRY_DSN`` is compiled into the frontend image when it is built.
After changing it, rebuild the frontend with ``docker compose build
frontend`` and start it again with ``docker compose up -d --wait``.

TLS terminator
==============

The frontend is published on ``127.0.0.1:8080`` only, for a TLS terminator on
the same server. The previous deployment published port 8080 on every
interface, so check where the terminator forwards to. The terminator must:

* terminate TLS and redirect plain HTTP to HTTPS;
* forward the ``Host`` header unchanged, because Django checks it against
  ``ALLOWED_HOSTS`` and the browser's ``Origin`` against it;
* set ``X-Forwarded-Proto`` to ``https``, replacing any value the client
  sent;
* append the client's address to ``X-Forwarded-For``;
* wait up to 120 seconds for a response;
* accept request bodies of up to 11 MiB;
* close idle connections to the frontend within 140 seconds, the
  frontend's keep-alive timeout.

nginx closes a connection after 140 seconds without a request. A terminator
or load balancer that keeps idle connections open longer sends some requests
on a connection that nginx is just closing, and answers them with 502. An
AWS Application Load Balancer's idle timeout, for example, must stay below
140 seconds.

With nginx as the terminator, the forwarding part looks like this:

.. code-block:: nginx

   client_max_body_size 11m;

   location / {
       proxy_pass http://127.0.0.1:8080;
       proxy_set_header Host $http_host;
       proxy_set_header X-Forwarded-Proto https;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       proxy_read_timeout 120s;
   }

The backend trusts ``X-Forwarded-Proto`` because ``ROLA_TRUST_PROXY`` is on,
and redirects every request that did not arrive over HTTPS. Without the
header, every request is redirected again, in a loop. Set
``ROLA_USE_X_FORWARDED_HOST`` only if the terminator replaces ``Host`` and
passes the original in ``X-Forwarded-Host``. Never publish the backend
itself: it trusts these headers from whoever sends them.

Cloudflare Tunnel
=================

``compose.tunnel.yaml`` publishes the site through a `Cloudflare Tunnel
<https://developers.cloudflare.com/tunnel/>`__ instead of a TLS terminator
on the server. Cloudflare terminates TLS and reads all traffic in clear
text. cloudflared, in the ``tunnel`` service, connects out to Cloudflare and
passes each request to the frontend, so the server needs no certificate and
no port that the internet can reach.

Merged after ``compose.production.yaml``, the file:

* adds the ``tunnel`` service, on a network that it shares with the frontend
  only, so that no route set in Cloudflare reaches the backend or the
  database;
* no longer publishes the frontend on ``127.0.0.1:8080``;
* gives ``migrate`` and ``backend`` an empty ``TUNNEL_TOKEN``, because
  ``env_file`` would otherwise hand them the token from ``.env``.

In Cloudflare, create a remotely managed tunnel and give it one route: the
site's host name, with the service ``http://frontend:8080``. The host name
belongs to a zone of the same Cloudflare account. Adding the route in the
dashboard creates the host name's DNS record, a CNAME to the tunnel, and
Cloudflare refuses the route while the host name has another A, AAAA or
CNAME record. Leave the route's HTTP Host Header setting empty, because
Django checks the unchanged ``Host`` (see `TLS terminator`_). Turn on Always
Use HTTPS for the zone, so that Cloudflare redirects plain HTTP itself. Then
change these lines of ``.env``:

.. code-block:: text

   COMPOSE_FILE=compose.production.yaml:compose.tunnel.yaml
   TUNNEL_TOKEN=<the tunnel's token>
   ROLA_NUM_PROXIES=2

Cloudflare sets ``X-Forwarded-Proto`` to the scheme the visitor used,
whatever the visitor sent, and appends the visitor's address to
``X-Forwarded-For``. cloudflared passes both on and adds nothing, and nginx
appends cloudflared's address, so Cloudflare and nginx are the 2 proxies
that ``ROLA_NUM_PROXIES`` counts (see `Client addresses`_).

Follow `First start`_ and `Upgrades`_ with ``docker compose pull db tunnel``
in place of ``docker compose pull db``. ``up --wait`` also waits until
cloudflared has a connection to Cloudflare. The site is public as soon as
the route exists and cloudflared has connected, which is before ``check
--deploy`` and ``createsuperuser`` in `First start`_; add the route
afterwards to keep the site closed until then. An upgrade that brings a new
cloudflared image restarts the ``tunnel`` service, and Cloudflare answers
visitors with an error page until it has connected again.

For :doc:`transfer`, create the tunnel and change ``.env`` while preparing
the new stack, but add no route yet: the host name's DNS record still points
at the old deployment. Where the transfer points the TLS terminator at
``127.0.0.1:8080``, delete that DNS record and add the route instead. To
roll back, remove the route and point the DNS record at the old deployment
again.

The token is all a connector needs. Every cloudflared that starts with it
joins the tunnel, and Cloudflare may send a visitor's request to any of
them, so run one stack with the token. If the token leaks, follow "Rotate a
compromised token" in Cloudflare's `tunnel token reference
<https://developers.cloudflare.com/tunnel/reference/tunnel-tokens/>`__:
replace the token, then delete the tunnel's connections. Replacing the token
alone only refuses new connections, and a connector that has already joined
keeps receiving requests.

Behind Cloudflare, some limits differ from those of a terminator on the
server:

* Cloudflare waits 125 seconds for a response, and only its Enterprise plan
  can change that. Gunicorn's 120 seconds remain the limit for `Contest
  downloads`_.
* Cloudflare accepts request bodies of up to 100 MB on its Free and Pro
  plans, more than nginx's 11 MiB.
* Cloudflare caches ``/media/`` and ``/assets/`` files for as long as nginx
  tells browsers to keep them, a year. A photograph that was deleted on the
  server can therefore stay available at its address until it is purged from
  Cloudflare's cache. ``/sw.js``, ``/site.webmanifest`` and the other files
  at the root come with ``Cache-Control: no-cache``, so Cloudflare checks
  them with nginx on every request, and a release reaches browsers on their
  next check, as without Cloudflare. Cloudflare keeps ``/static2/`` files,
  which come without a cache header, for two hours, and tells browsers to
  keep them for the zone's Browser Cache TTL, four hours by default, so the
  Django admin's stylesheets and scripts can lag an upgrade by that long.
* Cloudflare compresses HTML and JSON responses on their way to the
  visitor. nginx leaves the responses of ``/api`` and ``/django-admin``
  uncompressed, so that the tokens in them are not exposed to compression
  side channels; a Compression Rule in Cloudflare that turns compression off
  for these two paths keeps it that way.
* `JavaScript Detections
  <https://developers.cloudflare.com/cloudflare-challenges/challenge-types/javascript-detections/>`__,
  which are always on with Bot Fight Mode, work with the
  ``Content-Security-Policy`` that nginx sends (see `HTTPS and headers`_).
  Cloudflare reads the nonce from the policy header and adds it to the
  inline script it injects, which then loads its code from
  ``/cdn-cgi/challenge-platform/`` on the site's own origin. Cloudflare
  injects nothing into a response with ``Cache-Control: no-transform``,
  which nginx does not send.
* The policy makes browsers refuse the scripts of other Cloudflare features
  that add them to the site's pages. Cloudflare's `Content Security Policy
  reference
  <https://developers.cloudflare.com/fundamentals/reference/policies-compliances/content-security-policies/>`__
  lists what they need, and mentions no nonce for them: Rocket Loader a
  script from ``ajax.cloudflare.com``, Web Analytics one from
  ``static.cloudflareinsights.com``, and Scrape Shield, whose Email Address
  Obfuscation Cloudflare enables automatically, ``'unsafe-inline'``. Keep
  these features off for the site, or add the host they need to
  ``script-src`` in ``frontend/docker/default.conf`` and rebuild the
  frontend; allowing inline scripts would undo the policy.
* Do not cache the site's pages at Cloudflare, for example with a Cache
  Rule that caches everything. A cached page would replay one nonce to
  every visitor (see `HTTPS and headers`_). By default, Cloudflare does not
  cache a response with nginx's ``Cache-Control: no-store``, but a Cache
  Rule whose Edge TTL is "Ignore cache-control header and use this TTL"
  ignores that header completely and stores the page.

Client addresses
================

The login, registration and recovery limits count requests per client
address. Behind proxies, the backend takes that address from
``X-Forwarded-For``: it counts ``ROLA_NUM_PROXIES`` entries from the end of
the header, because each proxy appends the address it received the request
from. Set it to the number of proxies in front of Gunicorn: nginx and the TLS
terminator make 2, and every further proxy that appends to
``X-Forwarded-For``, such as a CDN or a load balancer, adds one. With
``compose.tunnel.yaml``, Cloudflare and nginx make 2, because cloudflared
does not append to the header.

* Too low, and every request seems to come from nginx or the terminator.
  All clients then share one budget, and 30 login attempts a minute from
  anyone lock everybody out of the API login, the Django admin login and
  the password change.
* Too high, and the counted entry is one the client wrote itself, so a client
  can claim a new address for each request and is never limited.

A client address is an IPv4 address, or the /64 network of an IPv6 address,
because an IPv6 host can use any address of its /64 network. An IPv4-mapped
IPv6 address, such as ``::ffff:192.0.2.1``, counts as its IPv4 address. An
internet provider that delegates a /56 or a /48 gives its subscriber 256 or
65,536 /64 networks, so such a subscriber can still spread requests over many
budgets. A zone identifier, such as ``%eth0``, is ignored.

If the counted entry is not a bare IP address, for example an empty one,
``unknown``, or one with a port or in brackets, every request that a limit
counts (login, registration, activation, password reset, and the Django
admin login and password change) fails with 500 and the error names
``ROLA_NUM_PROXIES``; other requests are unaffected, so check a login after
changing a proxy. Behind correctly counted proxies a proxy wrote that
entry, so check ``ROLA_NUM_PROXIES`` and how each proxy appends to
``X-Forwarded-For``.

Request limits
==============

* The API login (``POST /api/v1/tokens``), the Django admin login
  (``POST /django-admin/login/``) and the Django admin password change
  (``POST /django-admin/password_change/``), which checks the current
  password, share one budget of 30 attempts a minute per client address.
  Further attempts get 429 with ``Retry-After``.
* Registration and account activation each have their own budget of 60
  requests an hour per client address. Password-reset requests and
  confirmations share a budget of 30 requests an hour. Entrants behind one
  school or club network share these budgets.

The counters live in the ``rola_cache`` table, so all Gunicorn workers share
them. The Django admin is reachable from the internet; its login limit
slows password guessing, but staff accounts still need strong passwords.

HTTPS and headers
=================

Outside debug mode, the backend redirects HTTP to HTTPS, marks the session
and CSRF cookies secure, and sends ``Strict-Transport-Security`` with a
one-year ``max-age``, without ``includeSubDomains`` or ``preload``, because
it cannot know which subdomains serve HTTPS. The header comes with API and
admin responses. Once a browser has seen it, it uses only HTTPS for the host
for a year, so the site cannot move back to plain HTTP.
``manage.py check --deploy`` warns about the missing ``includeSubDomains``
and ``preload`` (``security.W005`` and ``security.W021``); that is intended.

nginx adds ``X-Frame-Options: DENY``, ``X-Content-Type-Options: nosniff``,
a ``Referrer-Policy`` and a ``Content-Security-Policy`` to the files it
serves, sends no version in ``Server``, and leaves proxied responses with
Django's own security headers.

The policy is ``script-src 'self' 'nonce-<nonce>'; object-src 'none';
base-uri 'self'; form-action 'self'``, where ``<nonce>`` is nginx's
``$request_id``: 16 random bytes from OpenSSL, in hexadecimal, new for every
response. With it, the site's pages run scripts from the site's own origin
and inline scripts that carry the response's nonce only, embed no plugins,
and submit forms only to the site itself. The application uses no inline
scripts: all of its scripts come from its own origin, and its pages do not
use the nonce. The nonce is there for a proxy or CDN that injects an inline
script and copies the nonce from the header onto it, as Cloudflare's
JavaScript Detections do (see `Cloudflare Tunnel`_). Anything else that puts
an inline script without the nonce, or a script from another host, into the
pages is refused by the browser and breaks: turn it off, or extend the policy
in ``frontend/docker/default.conf`` and rebuild the frontend. API and Django
admin responses do not carry the policy, because with a static bucket the
Django admin's scripts come from the bucket's host. The policy sets
no ``worker-src``, so the service worker falls under ``script-src``, which
it meets because ``/sw.js`` comes from the site's own origin. The page's
one script outside ``/assets/`` is ``/appearance.js``, which applies a
stored choice of the light or dark theme before the first paint; it is a
file because the policy allows no inline script.

The HTML document must not be served from a shared cache. A cache that
stores the page with its header gives every visitor the same nonce, which
anyone who fetched the page has seen, so markup injected into the page could
carry it and run as a script. Nor may a browser reuse its own copy: a copy
revalidated with a 304 is shown under the policy of the 304, whose nonce is
new, so the browser refuses the script that a proxy injected into the
stored copy. nginx therefore sends the document with
``Cache-Control: no-store``, sends no ``ETag`` for it, and answers a
request to revalidate a copy, by its ``Last-Modified`` or by the ``ETag``
it sent earlier, with the whole page instead of 304. The other files at the
site's root, such as the icons and the manifest, keep
``Cache-Control: no-cache``. The hashed files under ``/assets/``, which may
be cached for a year, carry a nonce as well; that does no harm, because a
browser applies only the document's policy to the page.

Organizers
==========

Organizers set up contests in the app's organizer section, under "Organize
contests" in the account menu, at ``/organizer/contests``. There they create
contests, and change the details, the themes, the notice and the
confirmation text of the contests that they organize. Superusers see the
section too, for every contest. An organizer needs neither a staff account
nor the Django admin.

Organizers also see what was entered in the contests that they organize:
the counts of photographs, submissions, authors, entrant accounts and
payments, in total and per theme, the jury's progress, the entries per day,
and the list of authors with their name, club, school, photographs per
theme and whether they paid. They also see the entries themselves, before
the results are published: each submission set with its photographs,
titles and descriptions, the author's mentor and distinction, and its
payment. Authors' email addresses, and
the entrant accounts behind them, stay visible only to superusers, and
their dates of birth only to superusers and the entrant account that
entered them. Organizers delete only their own submission sets, and only
superusers set payments.

A superuser marks an account as an organizer in the Django admin, at
``/django-admin/accounts/user/``, by ticking "Is organizer" on its page; the
list filters on the flag. The account must be active. An organizer who
creates a contest becomes its organizer. A contest created by a superuser,
in the app or in the Django admin, has no organizers until a superuser adds
them.

A contest may have several organizers, who all manage it alike. A superuser
adds and removes them in the contest's Django admin page, under
"Organizers", whose search offers only the accounts marked as organizers.
Organizers cannot add other organizers. An account cannot organize and
judge the same contest, because an organizer sees who entered each
submission and a judge rates them without knowing: the contest admin
refuses a judge of the contest as its organizer, and a judge cannot be
added to a contest that the account organizes. Superusers see every entry
anyway, so do not make a superuser a judge. Each change that an organizer
makes in the app is logged (see `Logs`_), and the contest's ``modified``
time records the latest.

Unmarking an account, or deactivating it, takes away every contest it
organizes at once, in the organizer section, the API and the Django admin
alike. Its links to contests stay, and the contest admin still saves a
contest with such a link, so marking the account again gives it back the
same contests. To take one contest from an organizer,
remove the organizer from that contest instead.

The Django admin shows and takes the dates in UTC, the server's time zone.
The organizer section shows and takes them in the time zone of the viewer's
browser, and names that zone next to the dates. A contest that starts at
10:00 in Ljubljana in summer therefore starts at 08:00 in the Django admin.

In the organizer section and the API, a contest's stage decides what can
change, so that no change moves a contest back to an earlier stage or
breaks the rules for the entries already made. A new contest's entries
close in the future and after they open, and its results are published no
earlier than its entries close. Its start date may have passed, for example
midnight of the current day, and then its entries open at once. Then:

* the title, the description and both texts change in every stage;
* the start date and what the upload form asks of entrants change until
  the contest starts, the end date until entries close, and the publish
  date until the results are published. The end and publish dates change
  only to a moment in the future, the start date also to one that has
  passed, and the three keep their order. A required club or school
  must also be visible;
* themes are added until entries close, and deleted only until the contest
  starts, while no entry can exist. A theme's title changes in every stage,
  and whether it is a series until the contest starts. Its number of
  photographs, from 1 to 100, changes freely until the contest starts, only
  rises while entries are open, and stays fixed once they close. A write
  that lists the themes lists 1 to 50 of them.

The API writes a contest's themes together with the contest, as its whole
list of themes, so a change that breaks one of these rules, in a field or in
a theme, stores nothing.

The Django admin does not apply these rules for superusers, apart from a
required club or school being visible and a theme's number of photographs
being from 1 to 100. A superuser can change any date, the entrant details
and the themes there in any stage, even where that breaks the rules for the
entries already made, so change a running contest in the organizer section
where possible. A staff account that is not a superuser sees only the
contests that it organizes there, and only while it is marked as an
organizer. Even with the ``contests.change_contest`` permission it changes
only their header image, the one setting that the organizer section does not
offer yet; it cannot add or delete contests, or
change their texts, dates, themes or organizers.

Additional host names
=====================

One deployment can serve several sites, each under its own host name, from
one database. The API on a host name knows only that site's contests and
everything in them: their themes, entries, payments, judging, results and
reports. A contest of another site answers 404, is left out of every list,
and its themes are refused in an upload. Accounts are shared by all sites,
so one login works on each, and the emails about an account link back to
the host name that the person used. A site is reached the way the main site
is, under its own host name: its links are ``ROLA_FRONTEND_URL`` with the
host name replaced, so they keep its scheme, port and path, for example
``http://club.localhost:8080`` under ``compose.yaml``. The institutions are shared too. The
Django admin lists the contests of every site, whichever host name it is
opened on.

The main site has no row: a host name in ``ALLOWED_HOSTS`` without a site
is another name of the main site and sees the contests without a site, as
``localhost`` does. To add a site:

#. In the Django admin, at ``/django-admin/accounts/site/``, a superuser
   adds the site with its host name, in lower case and without a scheme or
   port, for example ``club.example.org``.
#. Add the host name to ``ALLOWED_HOSTS``, and route it to the deployment
   through the TLS terminator (see `TLS terminator`_).
#. Create the site's contests in the app on its host name, or choose the
   site in a contest's Django admin page. Only superusers choose a
   contest's site, and a site with contests cannot be deleted.

Add the site before its host name reaches the deployment: until then the
host name shows the main site's contests. The Django admin refuses a site
for the host name of ``ROLA_FRONTEND_URL``, which would hide the main
site's contests there; do not add one for the main site's other host names
either.

Contest content
===============

A contest's notice (``notice_html``) and the confirmation text that entrants
see after an upload (``confirmation_html``) are HTML. The backend cleans both
with `nh3 <https://nh3.readthedocs.io/>`_ when a contest is saved in the
Django admin or written through the API, and keeps only:

* the prose elements: paragraphs, headings from ``h2`` to ``h6``, lists,
  quotes, code, tables, figures, images, links and inline emphasis. ``h1``,
  forms and their controls, iframes, ``svg`` and other embedded content,
  ``style`` and ``font`` go;
* the attributes ``title``, ``lang``, ``dir`` and ``style`` on every element,
  ``href``, ``hreflang`` and ``target="_blank"`` on links, ``src``, ``alt``,
  ``width`` and ``height`` on images, and the column and row spans and
  ``scope`` in tables. ``class``, ``id``, ``data-`` attributes and event
  handlers go;
* absolute ``http`` and ``https`` URLs and ``mailto`` addresses. A relative
  or protocol-relative URL, or one that does not parse, goes, so that a link
  or an image does not depend on the page that shows it. An absolute URL may
  still name the site itself; a viewer's browser that loads it changes
  nothing, because the Django admin changes data only on a ``POST`` with its
  CSRF token, and the API takes no cookies;
* in ``style``, the typographic properties: alignment, weight, italics, the
  underline or strike-through line, vertical alignment, white space and the
  list marker. Colours, sizes, margins, padding and positions go, so that a
  text reads the same in both appearances and stays inside its place on the
  page.

An element that goes keeps its text, except ``script`` and ``style``, whose
content goes too. Comments go, and every link gets
``rel="noopener noreferrer"``. A text saved before the backend cleaned it,
such as a transferred one, keeps its markup until it is saved again.

The frontend sanitizes both texts again before it shows them. It removes
scripts, event-handler attributes, classes, colours, iframes and embedded
objects, and it clips the text to its own box, so that an older text cannot
spread over the rest of the page with its margins.

Whoever can change a contest therefore cannot run script in entrants'
browsers, but still decides which text, links and images those pages show:
superusers, in the Django admin and through the API, and the accounts
marked as organizers, through the API, for the contests that they organize
(see `Organizers`_). A staff account that is not a superuser cannot change
the texts in the Django admin. Images may come from any host, which then
sees the entrant's address. Both texts are optional: a contest without a
notice shows none, and the page after an upload shows a default
confirmation text when the contest has none.

Payment buttons are not supported for now. The backend removes forms and
scripts from a confirmation text when it is saved. In an older text, a
payment provider's script does not run, and the policy in
`HTTPS and headers`_ lets a form submit only to the site itself.

Uploads
=======

The frontend uploads each photograph in its own request. The backend accepts
JPEG files only, and rejects a photograph larger than 10 MiB, or with a
longer edge above 6000 pixels, with a validation message. nginx accepts
request bodies of up to 11 MiB, so a photograph slightly over the limit gets
that message instead of a bare 413; the TLS terminator must accept the same size.
nginx buffers request bodies, so a slow upload does not hold a Gunicorn
worker.

Judges and, once the results are published, anyone can download the stored
photographs, so the backend stores each without the metadata that could
identify its author or the place where it was taken. It keeps the compressed
image unchanged, so the photograph loses no quality, and the metadata that
displaying it needs: the JFIF header, the ICC colour profile, the Adobe
colour transform and the EXIF orientation. It drops every other EXIF tag,
such as the camera owner, the copyright holder and the GPS position, XMP and
IPTC data, comments, embedded thumbnails and further pictures in the file.
The thumbnail is made from the stripped photograph and turned upright by its
EXIF orientation, because the thumbnail itself carries no EXIF data.
``manage.py stripphotometadata`` strips the photographs and thumbnails stored
before, under the same names; the data transfer runs it (see
:doc:`transfer`). It does not turn the thumbnails made before upright.

Contest downloads
=================

The contest download is the Download button of a contest in the Django
admin, which posts to ``/django-admin/contests/contest/<id>/download/``. It
needs a superuser, or a staff account that is marked as an organizer and is
one of the contest's organizers; creating the contest is not enough. The
URL builds the archive on POST only, with the admin's CSRF token, so a
link or image elsewhere cannot start a download; a GET redirects to the
contest's admin page. It is the longest request: the 120-second
limits of Gunicorn, nginx and the TLS terminator are set for it. The zip
archive is not compressed, so it is as large as the contest's photographs
together. A backend worker reads every photograph from storage and writes
the archive to a temporary file in the backend container, so its memory
does not grow with the contest, but the server needs as much free
disk as the archive while the download runs. For 300 photographs of 3 MB,
the archive was 901 MB, and the worker's peak memory grew by 4 MiB with the
photographs on disk and by 35 MiB with them in S3. Gunicorn sends the file
with ``sendfile`` and logs the download with 0 bytes; nginx's access log
has its size.

Gunicorn cuts the download off if building the archive and passing it to
nginx takes longer than 120 seconds. With ``ROLA_USE_S3`` on, the worker
reads each photograph from the bucket, so the time depends on the
connection to S3: download the largest contest once after the first start
or the transfer, and check that it completes.

nginx keeps up to 4 GiB of the response in a temporary file of its own, so
the worker is free again before a slow browser has the whole archive, and
the server needs that much free disk again until the download completes. An
archive larger than 4 GiB holds the worker at the browser's pace until the
download is almost complete, and Gunicorn cuts it off if that takes longer
than 120 seconds. Each download that runs at the same time needs as much
disk again.

If a download does not complete, write the contest's archive on the server
instead. ``manage.py exportcontest`` writes the same archive as the download
to a new file in the backend container, with no time limit. It refuses a
path that exists already, and removes the file again if writing it fails.
The contest's id is the number in the address of its page in the Django
admin. The archive holds the entrants' photographs, so copy it into a
directory that no other account on the server can read, then remove it from
the container:

.. code-block:: shell

   docker compose exec backend python manage.py exportcontest <id> /tmp/<name>.zip
   install -d -m 700 ~/rola-export
   docker compose cp backend:/tmp/<name>.zip ~/rola-export/
   docker compose exec backend rm /tmp/<name>.zip

Until the ``rm``, the server needs as much free disk as the archive twice.

Workers
=======

Each Gunicorn worker handles one request at a time, including the emails
that some requests send over SMTP, such as an upload's confirmation, with a
10-second connection timeout. Raise ``WEB_CONCURRENCY`` in ``.env`` when
requests queue, for example around a submission deadline; each worker is a
separate process with its own memory.

Gunicorn restarts a worker whose request takes longer than 120 seconds. The
longest request is the contest download; see `Contest downloads`_.

Account recovery
================

A password-reset request gets the same 202 response for unknown, inactive and
active addresses, but only an active account gets an email, and the request
sends it before answering. The response time can therefore still reveal
whether an address has an active account. The recovery limit slows such
probing; removing the difference would need asynchronous mail delivery.

Registration answers 202 with an empty body for every address. A new address
gets an activation link. An address that already has an account, active or
not, gets a password-reset link instead, and completing the reset activates
the account. Both paths hash the submitted password and send one email before
answering, so their response times are alike. Each registration of an
existing address therefore emails that account, limited like any
registration to 60 requests an hour per client address (`Request limits`_),
with no separate limit per recipient address.

A password reset link or a password change in the Django admin expires
the account's login tokens and invalidates the reset links already sent to
it. ``manage.py changepassword`` and a password written from
``manage.py shell`` do neither: the tokens and links stay valid until they
expire, tokens after two days and links after one. After such a change,
revoke them, filling in the address:

.. code-block:: shell

   docker compose exec -T backend python manage.py shell -c "
   from django.db.models import F
   from rola.accounts.models import Token, User
   user = User.objects.get(email__iexact='<address>')
   Token.objects.expire_for_user(user)
   User.objects.filter(pk=user.pk).update(password_reset_counter=F('password_reset_counter') + 1)
   "

Logs
====

nginx and Gunicorn write their access logs to the container output
(``docker compose logs``). Both record the path without the query string and
leave out the ``Referer``, because activation and password-reset links carry
their token in the query. Django logs request errors to the same output,
a line for each contest that the API creates or changes, together with its
themes. A line holds the ids of the account and the contest, the names of
the changed fields, and the ids of the themes added, changed and deleted,
but not their values.

PostgreSQL logs its errors to the same output. ``compose.production.yaml``
starts it with ``log_error_verbosity=terse`` and
``log_min_error_statement=panic``, so the log keeps only the error message,
such as the name of a violated constraint. With the defaults, it would also
keep the failed statement and the error's detail, which hold the row's
values, such as a participant's email address, name or password hash.

nginx's error log goes to the same output. For a request that fails inside
nginx, for example while the backend is unreachable, it records the full
request line, query string included, and the ``Referer``. Such a line can hold
an activation or reset token, so treat the container output as confidential:
do not share it or forward it to a log service unfiltered.

With ``compose.tunnel.yaml``, cloudflared logs to the same output. It does
not log the requests it passes on, but for a request that it cannot pass to
the frontend, or that the visitor aborts, it records the full address, query
string included, so such a line can hold an activation or reset token too.
Cloudflare also streams cloudflared's log, with the address and headers of
every request, to account members who may edit the tunnel, in the dashboard
and through ``cloudflared tail``. Give that permission only to people who
may read the container output.

First start
===========

For an empty database:

.. code-block:: shell

   docker compose pull db
   docker compose build --pull
   docker compose up -d --wait
   docker compose exec backend python manage.py check --deploy
   docker compose exec backend python manage.py createsuperuser

To start from the previous deployment's data, follow :doc:`transfer` instead,
and create no account before the transfer.

Upgrades
========

Check out the new revision, then:

.. code-block:: shell

   docker compose pull db &&
   docker compose build --pull &&
   docker compose run --rm migrate &&
   docker compose up -d --wait

The Compose files and Dockerfiles name exact image tags, and the images'
publishers rebuild those tags with operating-system security fixes. ``pull
db`` and ``build --pull`` fetch the current image for each tag, and ``run``
and ``up`` then recreate the containers whose image or service definition
changed. Without them, Docker keeps using the copies it pulled first.

``run`` runs the release command from the new image while the previous
backend still serves requests. If ``pull db`` fetched a new image, or the
new revision changes the ``db`` service in ``compose.production.yaml``,
``run`` first recreates the ``db`` container, and ``/api`` and the Django
admin answer with a server error until PostgreSQL accepts connections
again, usually after a few seconds.

If ``run`` fails, ``&&`` stops the commands before ``up``: the backend has
not been replaced and the previous release keeps serving. Do not run ``up``
until ``run`` succeeds, because ``up`` would replace the backend and run the
same failing ``migrate`` again, which leaves no backend serving.

``up`` replaces the backend and runs ``migrate`` again, which finds nothing
to apply. ``/api`` and the Django admin are unavailable from when
it stops the old backend until the new one starts serving, once ``migrate``
has finished and Gunicorn has started. ``--wait`` returns when the new
backend passes a health check, the first of which runs about 15 seconds
after it starts, or with an error if the new backend does not become
healthy.

If ``up`` fails, the previous backend is already gone. Check out the
previous revision, then run ``docker compose build`` and ``docker compose up
-d --wait`` to start it again. Checking out the previous revision does not
undo the new migrations, so a migration that changed the schema in a way the
previous release cannot use blocks this recovery.

Releases and the service worker
===============================

The frontend is an installable web app: the build adds a manifest,
``/site.webmanifest``, and a service worker, ``/sw.js``, that browsers
register for the whole site. Browsers offer installation and register the
worker only over HTTPS, which `TLS terminator`_ already requires, and on
``localhost``.

The worker keeps a copy of the build's own files: its scripts, styles,
fonts, icons, the manifest and ``index.html``. It serves the scripts,
styles, fonts, icons and the manifest from that copy. The application's pages come from nginx whenever the
network can be reached, whatever nginx answers; only when the request fails
does the worker answer with its stored ``index.html``, so the site opens
without the network and, offline, shows its shell with a notice. It stores
nothing else. Requests to ``/api``, ``/django-admin``, ``/media`` and
``/static2``, photographs in S3, and any path with a file extension that it
does not hold go to the network and the browser's HTTP cache as without a
worker.

The worker stores ``index.html`` even when nginx forbids caching it, because
the Cache API that holds the worker's copy is not an HTTP cache. It stores
the response with the headers it came with, including the
``Content-Security-Policy`` and its nonce, and uses it only when the network
cannot be reached, so an offline page shows a nonce under the policy that
was sent with it. Online, every page load gets a new document with a new
nonce from nginx.

nginx sends these caching headers for the frontend's files:

.. list-table:: Frontend caching
   :header-rows: 1
   :widths: 35 30 35

   * - Path
     - ``Cache-Control``
     - Missing file
   * - ``/assets/``
     - ``public, max-age=31536000, immutable``
     - 404
   * - ``/sw.js``, ``/site.webmanifest``
     - ``no-cache``
     - 404
   * - other files at the root, such as icons and ``/appearance.js``
     - ``no-cache``
     - 404
   * - every other path, and ``/index.html``
     - ``no-store``
     - ``index.html``, the application

The manifest goes out as ``application/manifest+json``. A missing file at
the root answers 404 instead of the application, because a browser that
asked for ``/sw.js`` would otherwise try to run the application's HTML as a
worker.

After an upgrade, a page that is opened or reloaded online comes from nginx
and runs the new release at once. A page that was already open keeps its
version until the person presses Reload in the prompt. A browser checks for
a new worker when it opens the site, and the application asks it to check
again when the site is shown again or gets focus, at most once a minute,
which also covers an installed app resumed from the app switcher. The new
worker downloads the new release in the background and then waits, and each
open page asks it whether it was built together with that page and whether
any other window of the site is open. A page of the new release that is the
site's only window lets it take over at once, without a prompt or a reload.
While other windows are open, one of them may still run the previous
release, so a page of the new release leaves the worker waiting and asks
again at its next check; the worker takes over once that page is alone. A
page of the previous release shows "A new version is available." with
Reload and Later, and loads the new release only after Reload. It never
reloads by itself, because an entrant may be uploading and a judge scoring.
Until the new worker takes over, the old worker serves the old release's
files from its copy, so the open pages keep working although the server no
longer has them. Taking over deletes that copy, so once a person has
pressed Reload in one window, a page of the previous release in another
window that loads a part it has not loaded yet fails into the error page
with Reload. Later puts the prompt off until the next release or the next
page load.

Cutover from the previous deployment
====================================

* Set ``VITE_SENTRY_DSN`` to the value the previous frontend used. Its
  source had the Sentry DSN hard-coded in ``frontend/src/App.tsx``.
* Transfer the data as :doc:`transfer` describes. It ends with pointing the
  TLS terminator at ``127.0.0.1:8080``, and everyone logs in again
  afterwards.
* The confirmation texts transferred from the previous deployment hold
  PayPal button markup, which no longer runs (see `Contest content`_), so
  the confirmation page shows their bank-transfer or other text without the
  buttons. :doc:`transfer` lists these contests; review their confirmation
  texts in the Django admin, where saving a contest removes the markup.

Maintenance
===========

* Django admin sessions stay in the database after they expire. Remove them
  regularly, for example weekly with this crontab line, for a checkout in
  ``/srv/rola``. cron starts in the home directory, so the line changes to
  the checkout, where ``.env`` selects the Compose file:

  .. code-block:: text

     0 4 * * 1 cd /srv/rola && docker compose exec -T backend python manage.py clearsessions

* Photographs uploaded by a form that failed or was abandoned stay stored
  without a submission, and so does an image whose delete failed; the
  backend logs ``Unable to delete stored image <name>.`` for it. Delete them
  weekly as well:

  .. code-block:: text

     0 4 * * 1 cd /srv/rola && docker compose exec -T backend python manage.py deleteorphanphotos

  The command deletes uploads that no submission holds, and the stored files
  in ``photos/`` and ``thumbs/`` that no upload references, once they are a
  day old, so uploads in progress and contest header images stay. It prints
  how many of each it deleted; ``--dry-run`` prints the counts and deletes
  nothing.
* The ``db`` and ``media`` volumes hold all state; ``collectstatic`` refills
  the ``static`` volume on every start. The application has no backup
  feature of its own.
* With ``ROLA_USE_S3`` on, photographs are stored in the media bucket
  instead of the ``media`` volume, and static files in the static bucket
  instead of the ``static`` volume when
  ``ROLA_AWS_STATIC_STORAGE_BUCKET_NAME`` names one. Without a static
  bucket, ``collectstatic`` fills the ``static`` volume and nginx serves it
  under ``/static2/``, as without S3, and no bucket needs public access.
  Keep the media bucket private: the backend
  signs every photograph URL, and a signed URL is valid for one hour. Static
  file URLs are not signed, because the Django admin's stylesheets load their
  images by relative URLs, which cannot carry a signature. Give the static
  bucket a bucket policy that lets anyone read its objects:

  .. code-block:: json

     {
       "Version": "2012-10-17",
       "Statement": [
         {
           "Effect": "Allow",
           "Principal": "*",
           "Action": "s3:GetObject",
           "Resource": "arn:aws:s3:::<static bucket>/*"
         }
       ]
     }

  S3 Block Public Access refuses such a policy. On the static bucket only,
  turn off its two settings for bucket policies, ``BlockPublicPolicy`` and
  ``RestrictPublicBuckets``, and keep the two for ACLs on. S3 applies the
  stricter of the account's and the bucket's settings, so the account must
  have those two off as well. Leave Block Public Access fully on for the
  media bucket.
* A PostgreSQL major upgrade needs a dump and a restore into a new ``db``
  volume; pointing a newer image at the old volume does not work.
