Unreleased
==========

The backend moves to Django 6.1 and Django REST framework 3.18, the frontend
to React 19, React Router 8 and Redux Toolkit on Rola's own design system
with React Aria Components instead of MUI, and the deployment to current
images. The existing data moves to the new stack through a one-off
transfer; see ``docs/transfer.rst``.

API changes
-----------

* The account endpoints move to resource paths, and only login answers with
  a body. Login is ``POST /api/v1/tokens`` and answers 201 with the token.
  Registration is ``POST /api/v1/users`` and answers 202. Activation is
  ``POST /api/v1/activations`` and the password reset
  ``POST /api/v1/password-resets``; both answer 204. A password-reset
  request is ``POST /api/v1/password-reset-requests`` and answers 202. They
  used to be ``POST`` on ``/api/v1/user/login``, ``/api/v1/user``,
  ``/api/v1/user/activate_account``, ``/api/v1/user/password_reset`` and
  ``/api/v1/user/request_password_reset``, which answered 200, or 201 for
  registration. The five ignore the ``Authorization`` header, so a stale
  token no longer fails a registration with 401.
* Logout, the one account operation that needs a token, is
  ``DELETE /api/v1/tokens/current``. It expires the login token that the
  request carries and answers 204 with an empty body. The account's other
  tokens stay valid, and a later request with the expired token answers 401.
  The API had no logout, so a token stayed valid until it expired, two days
  after the login.
* The account list and profile are removed: ``GET /api/v1/user`` with its
  ``?current=`` filter, ``GET``, ``PUT``, ``PATCH`` and ``DELETE`` on
  ``/api/v1/user/{id}``, and ``POST /api/v1/user/{id}/change_password``
  answer 404. A password is changed through the reset email, and accounts
  are deleted in the Django admin.
* ``GET /api/v1/users/current`` answers with the caller's account: ``id``,
  ``email``, ``first_name``, ``last_name``, the roles ``is_organizer`` and
  ``is_superuser``, and ``language``, ``en``, ``sl`` or ``null`` while the
  app has not reported it. ``PATCH`` changes ``language`` only, the one
  writable field, ignores the others, and answers 200 with the account; a
  code outside ``en`` and ``sl`` answers 400. Both need a login token and
  answer 401 without a valid one; ``PUT`` answers 405.
* Registration takes an optional ``language``, ``en`` or ``sl``, which a new
  account keeps and its activation email is written in. Registering an
  address that has an account leaves that account's language as it is, and
  writes its email in the submitted language only while the account's is
  unknown.
* A password-reset request takes an optional ``language``, ``en`` or ``sl``,
  in which the email is written while the account's language is unknown; the
  account does not keep it. Another value answers 400, whether or not the
  address has an account.
* Deleting an account also deletes its postal address, which used to stay
  in the database after the account was gone.
* Registration answers 202 with an empty body for every address, instead of
  the new profile, or 400 "user with this email already exists." for an
  address that has an account. Such an address gets an email with a
  password-reset link instead of an activation link, and a password reset
  now also activates an inactive account, which used to get 400 "Account is
  not activated, contact support.". Two registrations of one address at once
  no longer fail with 500.
* Email addresses are stored in lowercase and matched without regard to case.
  Registering a domain-case variant of an existing address used to fail with
  500, and a local-part variant created a second account.
* An activation link answers 204 each time it is used until it expires. Once
  the account was active it used to answer 400 "Bad token.", so opening the
  link again, or retrying after a lost response, reported it as invalid.
* A password-reset request gets the same empty 202 response for unknown,
  inactive and active addresses; unknown addresses used to get 404.
  Malformed activation and reset tokens get 400.
* Activation and reset emails link to the frontend under
  ``ROLA_FRONTEND_URL``; the backend placeholder pages that answered 501 are
  gone.
* Login allows 30 attempts a minute per client address, shared with the
  Django admin login and password change, which checks the current
  password. Registration and activation each allow 60 requests an hour per
  client address, and password-reset requests and confirmations share 30
  an hour. Requests beyond a limit get 429. Over IPv6, all addresses of one
  /64 network count as one client address.
* ``/api-auth/``, Django REST framework's session login, is removed. The API
  accepts only the login token.
* The login token is sent as ``Authorization: Bearer <token>``.
  ``Authorization: Token <token>`` is no longer recognised: a request with it
  is handled as anonymous. A 401 carries ``WWW-Authenticate: Bearer``.
* A login token is ``rola_st_`` followed by 64 hexadecimal digits instead of
  40 hexadecimal digits, and a credential without that prefix answers 401
  "Invalid token".
* The database stores the SHA-256 digest of a login token instead of the
  token, so a token cannot be read from the ``accounts_token`` table or from
  a copy of the database.
* The contest and institution lists move to plural paths:
  ``GET /api/v1/contests``, ``GET /api/v1/contests/{id}`` and
  ``GET /api/v1/institutions``, with unchanged responses apart from the
  removed and renamed fields below. The singular ``/api/v1/contest`` and
  ``/api/v1/institution`` paths answer 404.
* Organizers create and change contests, and not only superusers.
  ``POST /api/v1/contests`` takes an active organizer or a superuser and
  answers 201, and ``PATCH /api/v1/contests/{id}`` takes an account that
  manages the contest and answers 200. Other accounts get 403, also for a
  contest that another organizer manages, and a caller without a login
  token gets 401. ``PUT`` and ``DELETE`` on ``/api/v1/contests/{id}`` answer
  405 to organizers and superusers, 403 to other accounts and 401 without
  one: superusers used to replace and delete contests there, and now delete
  them in the Django admin. The contest admin now also sets ``club_visible``
  and ``school_visible``, which decide whether the upload form shows the
  club and school inputs and whether results show them; they used to be
  settable only through the API.
* The contest list takes ``?managed=true``, which lists only the contests
  that the caller organizes, every contest for a superuser and none for
  anyone else; ``GET /api/v1/contests/{id}?managed=true`` answers 404 for a
  contest that the caller does not manage. The list keeps ``?is_active=``
  and no longer declares ``?submitted=``, and the institution list no
  longer declares ``?kind=``, ``?name=`` or its ``name`` lookups; such
  parameters are ignored, as is ``?is_active=`` on
  ``/api/v1/judging/contests``.
* The contest list takes ``?results_published=true``, which lists only the
  contests whose results are published, and ``?results_published=false``,
  which lists the others.
* ``GET /api/v1/contest-statistics/{id}`` counts a contest's photographs,
  submissions, authors, entrant accounts, submission sets and the paid ones,
  in total and per theme, its judges and their ratings of paid submissions
  against those expected, and its submissions per day in the server's time
  zone. A submission counts as paid once, however many paid sets hold it,
  and a set whose submissions were all deleted, a withdrawn upload, counts
  neither as a set nor towards an account or an author's payment.
* ``GET /api/v1/contest-authors?contest={id}`` lists, page by page, the
  authors with an entry in a contest, ordered by last and first name: their
  name, club and school, their photographs and submissions per theme and in
  total, and whether ``all``, ``some`` or ``none`` of their submission sets
  in the contest are paid. Without ``?contest=`` it answers 400.
* Both report endpoints answer only the contest's organizers and superusers,
  404 to other accounts, also for an unknown contest, and 401 without a
  login token. They never send an author's email, date of birth, mentor or
  distinction; organizers read an author's mentor and distinction on the
  author's submission sets.
* ``GET /api/v1/contest-authors`` takes ``?search=``, words separated by
  spaces, each of which an author's first name, last name, club or school
  must contain, ignoring case, and ``?paid=``, one of ``all``, ``some`` and
  ``none``, which keeps the authors with that payment state. An author
  whose sets have no payment counts as ``none``. Another ``?paid=`` value
  answers 400, and the page's ``count`` counts the authors that the filters
  keep.
* A contest's organizers list and retrieve its submission sets in
  ``GET /api/v1/submission-sets`` and ``GET /api/v1/submission-sets/{id}``,
  with their submissions, titles and photographs and the author's club,
  school, mentor and distinction, also those of other accounts and before
  the results are published. They still delete only
  their own sets: deleting another account's set answers 404. The list
  takes ``?author=``, an author's id.
* ``GET /api/v1/payments`` answers active organizers too, with the payments
  of the contests that they organize, and an organizer of no contest gets
  an empty list. Other accounts that are not superusers still get 403, and
  ``PUT /api/v1/payments/{submission_set}`` stays for superusers only.
* An author's ``date_of_birth`` in the entries endpoints is ``null`` except
  for superusers and the author's own account, as ``email`` is ``null``
  except for superusers.
* A contest's writes follow the rules of its stage and answer 400 with the
  errors keyed by field. A new contest ends in the future and may start in
  the past, which opens its entries at once; its end date comes after its
  start date, and its publish date, now required, no earlier than its end
  date. The title, description and both texts change at any time; the
  start date and the entrant details until the contest starts, the end
  date until entries close and the publish date until the results are
  published, keeping the dates in order. A changed end or publish date
  must be in the future, while a changed start date may have passed. A
  required club or school must also be visible. A value sent unchanged is
  not a change, so a client may send back a value that can no longer
  change.
* A contest's themes are written with the contest. ``POST /api/v1/contests``
  takes ``themes``, a list of 1 to 50 themes with ``title``,
  ``max_photos`` and optionally ``is_series``, and creates the contest and
  its themes together. ``PATCH /api/v1/contests/{id}`` optionally takes
  ``themes`` as the contest's whole list: an item with an ``id`` changes
  that theme, an item without one adds a theme, and a theme that the list
  leaves out is deleted. Every item states its ``title`` and ``max_photos``,
  and a value sent unchanged is not a change. A theme belongs to its
  contest's creator, whoever adds it, and responses list the themes as
  before.
* A theme's writes follow the stage of its contest and are refused with 400,
  and then nothing of the request is stored. An item's errors are keyed by
  its position in the list, as in ``{"themes": {"1": {"is_series": [...]}}}``:
  an ``id`` on a new contest, an ``id`` that is not one of the contest's
  themes or that the list repeats, and a change that the stage keeps fixed.
  The title changes at any time, ``is_series`` until the contest starts,
  and ``max_photos`` freely until then, only upwards while entries are open
  and not after they close. Errors about which themes the list holds come
  as a list, as in ``{"themes": ["..."]}``, once every item is valid: an
  empty list, a theme added after entries close, a theme deleted after the
  contest starts, and the deletion of a theme with submissions. A
  ``themes`` that is not a list, or a list of more than 50, is refused as
  ``{"themes": {"non_field_errors": ["..."]}}``.
* Contests in ``/api/v1/contests`` and ``/api/v1/judging/contests`` carry
  their ``publish_date``. Their dates are written with an offset from UTC,
  and a date without one answers 400. Their ``notice_html`` and
  ``confirmation_html`` are cleaned with nh3 when they are written, as in
  the contest admin, and take up to 50,000 characters, and ``description``
  up to 5,000. ``header_image`` is read-only, and ``login_required`` and the
  organizers are not part of the API.
* A required club or school is always visible: the database refuses a
  contest with ``club_required`` but not ``club_visible``, or
  ``school_required`` but not ``school_visible``, and the contest admin
  answers that combination with a form error. The upload form used to
  refuse every entry of a contest that required a hidden school, and to
  ignore a required club that it hid; the results show neither while it is
  hidden. ``docs/transfer.rst`` checks the old contests for it.
* Themes in ``/api/v1/contests`` no longer carry ``submissions_number``, the
  count of all their submissions. Themes in ``/api/v1/judging/contests``
  keep it as ``submission_count``, which counts paid submissions.
* The entries endpoints move to plural paths: ``POST /api/v1/authors``,
  ``POST /api/v1/files``, ``GET /api/v1/submissions``,
  ``DELETE /api/v1/submissions/{id}``, ``GET`` and ``POST``
  ``/api/v1/submission-sets``, and ``GET`` and ``DELETE``
  ``/api/v1/submission-sets/{id}``. The singular ``/api/v1/author``,
  ``/api/v1/file``, ``/api/v1/submission`` and ``/api/v1/submissionset``
  paths answer 404.
* An upload is ``POST /api/v1/submission-sets`` with a body of ``author``,
  the id of one of the requester's authors, and ``submissions``, a non-empty
  list of ``SubmissionCreateRequest`` items with ``theme``, ``title``,
  ``description`` and ``files``, the ids of the requester's unattached
  uploads. It answers 201 with the created set as
  ``GET /api/v1/submission-sets/{id}`` answers it, its submissions in the
  order of the request. It replaces ``POST /api/v1/submission``, which took
  one submission or a list, each with its own ``author``, wrote the author
  and photographs as ``{"id": …}`` objects, and answered with the
  submissions in the ``SubmissionWrite`` shape, with ids in place of the
  author and photographs. The submissions and their set are created in one
  transaction: an empty list, submissions in two contests and a photograph
  used twice answer 400 and create nothing. A submission needs at least one
  photograph: an empty ``files`` list answers 400, and used to be accepted.
  A submission's field errors are under ``submissions``, keyed by its index.
* ``POST /api/v1/submission-sets`` accepts an optional ``Idempotency-Key``
  header with a UUID. A request that repeats the key of an earlier upload by
  the same account creates nothing and sends no email: it answers 200 with
  that upload's set, also after the contest has closed. Once all of the
  set's submissions are deleted, a request with the key is entered as a new
  upload. A key that is not a UUID answers 400. A retry after a lost
  response used to enter the submissions again and send a second
  confirmation email.
* ``PUT /api/v1/submission-sets/{id}`` replaces the entries of the set's
  author in its contest, across all of that author's sets there, and
  answers 200 with the set as ``GET /api/v1/submission-sets/{id}`` answers
  it. The body is ``author``, the author's details as ``POST /api/v1/authors``
  takes them, and ``submissions``, a non-empty list of
  ``SubmissionEditRequest`` items with ``theme``, ``title``, ``description``
  and ``files``, and the ``id`` of an entered submission. An entered
  submission keeps its theme and creation date; one without ``id`` is
  created in a theme of the contest and added to the set; entered
  submissions and photographs that the body leaves out are deleted, with
  their ratings and rewards. A photograph is one of the author's entered
  ones, which may move to another submission, or one of the requester's
  unattached uploads. A kept submission whose photographs change loses its
  ratings and reward. The author's details change in place, or, when the
  author has entries in another contest, in a copy that this contest's
  entries move to. The edit sends no email and leaves payments as they are.
  Only the set's own account may edit it: another account's set answers 404,
  also to the contest's organizers and to superusers. A closed contest
  answers 403, and a changed theme, a theme of another contest, an
  unavailable or repeated photograph, a submission outside the entry and
  more than a theme's ``max_photos`` photographs answer 400. ``PATCH``
  answers 405.
* An upload's author and photographs must belong to the requester, and a
  photograph can belong to only one submission. Such requests answer 400.
* Every error on a submission's ``files`` is a list of messages, as on the
  other fields. An upload deleted while an upload request attached it used
  to answer ``{"files": "An upload is no longer available."}``, with a
  string.
* Removed operations: the author list, and ``GET``, ``PUT``, ``PATCH`` and
  ``DELETE`` on an author; reading, creating, replacing and updating a
  single submission; and the ``?theme=`` filter of the submission list.
  ``GET /api/v1/authors``, ``POST /api/v1/submissions`` and ``GET``,
  ``PUT`` and ``PATCH`` on ``/api/v1/submissions/{id}`` answer 405, and
  ``/api/v1/authors/{id}`` answers 404. The submission list ignores
  ``?theme=``, and ``/api/v1/judging/submissions`` and
  ``/api/v1/results/submissions`` no longer declare ``?contest=`` and ignore
  it.
* Submissions can be entered and deleted only while their contest accepts
  entries: from its start date to its end date, and before its results are
  published. Outside that window these requests answer 403 with the detail
  "This contest is not accepting entries."; superusers can still delete a
  submission set until publication. An author can enter at most a theme's
  ``max_photos`` photographs in it, and more answer 400. Submissions used to
  be accepted at any time and in any number, and could be changed or
  deleted until publication, also while the jury rated them.
* Only the owner can delete a submission, and deleting another account's
  submission answers 404. ``GET /api/v1/submissions`` lists only the
  requester's own submissions, also after publication and for
  administrators.
* ``POST /api/v1/files`` accepts JPEG files only and answers 400 for another
  image format or a damaged JPEG file. Other formats used to be stored or to
  fail with 500, as a truncated JPEG file did. The stored photograph that
  ``file`` links to no longer carries the upload's identifying metadata.
* The contest download moves from ``/core/contest/{id}/download`` into the
  Django admin, at ``/django-admin/contests/contest/{id}/download/``, so it
  needs a staff login. It builds the archive on POST only, with the admin's
  CSRF token, redirects a GET to the contest's admin page, and answers 403
  to anyone but superusers and the contest's organizers; creating
  the contest no longer suffices. Its archive holds every photograph of each
  submission, read through the configured storage.
* Payments move to ``/api/v1/payments``, where only superusers set them.
  ``GET /api/v1/payments`` lists them, filtered only by the comma-separated
  ``?submission_set__in=``. ``PUT /api/v1/payments/{submission_set}``, with
  the submission set's id in the path and a body of ``{"paid": …}`` alone,
  sets that set's payment: it answers 201 with the payment when it creates
  it and 200 when the payment existed, and 404 for an unknown set.
  ``submission_set`` in the body is ignored. It replaces
  ``POST /api/v1/payment`` with a body of ``submission_set`` and ``paid``,
  which answered 201 also when it updated an existing payment.
* Removed payment operations and filters: ``GET``, ``PUT``, ``PATCH`` and
  ``DELETE`` on a payment by its own id, and the list's ``?submission_set=``
  and ``?paid=`` filters. The singular ``/api/v1/payment`` paths answer 404,
  ``POST /api/v1/payments`` and ``GET``, ``PATCH`` and ``DELETE`` on
  ``/api/v1/payments/{submission_set}`` answer 405, and the list ignores
  ``?submission_set=`` and ``?paid=``.
* Judging and results move to plural paths:
  ``GET /api/v1/judging/contests``, ``GET /api/v1/judging/submissions``,
  ``GET /api/v1/judging/ratings``, ``GET /api/v1/results/submissions`` and
  ``GET /api/v1/results/submissions/{id}``. The ``/api/v1/judge/…``,
  ``/api/v1/rating`` and singular ``/api/v1/results/…`` paths answer 404.
* ``/api/v1/judging/submissions`` leaves out each submission's author. Judges
  used to get the author's name, date of birth, school, mentor, club and
  distinction, which the jury view does not show.
* A judge sets a rating with ``PUT /api/v1/judging/ratings/{submission}``,
  with the submission's id in the path and a body of ``{"rating": …}``
  alone; ``submission`` in the body is ignored. Only a judge of the contest
  can set a rating, only for a paid submission, as the judging list shows,
  and only until the results are published. The request answers 201 with
  the rating when it creates it and 200 when the judge had rated the
  submission. It answers 404 with the same body when the submission does
  not exist, the caller is not a judge of its contest or it is not in a paid
  submission set, also after its payment was revoked, and 403 once the
  contest's results are published. An id of more than 18 digits answers the
  404 of an unknown path. It replaces ``POST /api/v1/rating`` with a body of
  ``submission`` and ``rating``, which answered 201 also when it replaced a
  rating, and 401 to a caller who was not a judge of the contest. Rating an
  unpaid submission used to succeed through the API, so its score counted
  towards acceptance in the results.
* A judge clears a rating with
  ``DELETE /api/v1/judging/ratings/{submission}``, which answers 204 with an
  empty body whether or not the judge had rated the submission, so a
  repeated clear answers 204 too. It deletes only the caller's own rating
  and answers the PUT's 404 and 403 under the same rules. It replaces
  ``DELETE /api/v1/rating/{id}``, which took the rating's own id and
  answered 404 once the rating was gone, also to a retried clear.
* Removed rating operations: ``GET``, ``PUT`` and ``PATCH`` on a rating by
  its own id. ``POST /api/v1/judging/ratings`` and ``GET`` and ``PATCH`` on
  ``/api/v1/judging/ratings/{submission}`` answer 405.
* A judge has one rating per submission. Two saves of a judge's first rating
  at once used to store two ratings, which the results added up and which
  made every later change of that rating fail with 500; now the later save
  updates the rating.
* An account is a judge of a contest at most once, and the database refuses
  a second judge row for the same contest and account. An account added
  twice used to get 500 from ``PUT /api/v1/judging/ratings/{submission}``
  for every submission of that contest, and each of its judge rows could
  hold a rating of the same submission, which the results added up.
* A rating's score is an integer from 1 to 10, as the jury view offers, and
  other values answer 400. Any integer used to be stored, so a single score
  outside that range could outweigh all other judges in the totals that
  decide acceptance and ranking.
* A theme's results are ``GET /api/v1/results/submissions?theme={id}``, a
  paginated list of ``SubmissionResults`` in primary-key order. It replaces
  ``GET /api/v1/results/theme/{id}``, which answered the theme with all its
  entries in one response. The list and
  ``GET /api/v1/results/submissions/{id}`` serve every entry in a paid
  submission set of a theme that has results, once the contest's results
  are published; both used to serve only accepted entries, and the detail
  answered 404 for the others. A theme without results or of an unpublished
  contest lists no entries; the theme path answered 404 for it, and 500 for
  a published theme without results.
* A result's ``accepted`` is true when the total of its ratings reaches the
  theme's threshold; an entry without ratings is never accepted. ``score``,
  the total of the ratings, and ``files`` are ``null`` unless the entry is
  accepted. The total used to be ``rating`` in the submission results, the
  name of a single judge's rating, and theme results showed the total of
  every entry, accepted or not.
* The results publish only entries in a paid submission set, as judging
  lists only those. A result author's ``school`` is ``null`` unless the
  contest sets ``school_visible``, and ``club`` unless it sets
  ``club_visible``. The results used to include unpaid entries and every
  author's school and club.
* The authors in the results have only ``id``, ``first_name``,
  ``last_name``, ``school``, ``club``, ``country``, ``reward`` and
  ``reward_theme``; their date of birth, mentor, distinction, email and
  timestamps are no longer public.
* ``reward_theme`` in a result's author is an integer, the rewarded theme's
  id; theme results gave the same number as a string.
* The API answers JSON only. Django REST framework's browsable HTML pages,
  whose forms showed any account the titles of every submission, are gone:
  ``?format=api`` answers 404 and a request that accepts only ``text/html``
  answers 406.
* Request bodies are JSON, except the JPEG body of ``POST /api/v1/files``. A
  form-encoded or multipart body answers 415; such bodies used to be
  accepted.
* No list takes ``?ordering=``: each ignores it and keeps its default order.
  The lists used to sort by any of their fields, and the submission results
  by ``?ordering=rating_sum``.
* The id filters take integers: ``?contest=`` on ``/api/v1/submissions`` and
  ``/api/v1/submission-sets``, ``?author=`` on ``/api/v1/submission-sets``,
  ``?theme=`` on ``/api/v1/judging/submissions``
  and ``/api/v1/results/submissions``, ``?theme=`` and ``?submission=`` on
  ``/api/v1/judging/ratings``, and the comma-separated
  ``?submission_set__in=`` on ``/api/v1/payments``. Any other value answers
  400 with an error for that filter alone, and an id that matches nothing,
  or nothing the caller may see, answers an empty list. A value that was not
  a number used to answer 500 on ``?contest=`` of the submission lists and
  ``?theme=`` of ratings, and an unknown id on the other filters answered
  400 "Select a valid choice.".
* Fields are renamed. Contests in ``/api/v1/contests`` and
  ``/api/v1/judging/contests``: ``dob_required`` to
  ``date_of_birth_required``, ``club_show`` to ``club_visible`` and
  ``school_show`` to ``school_visible``. Their themes: ``n_photos`` to
  ``max_photos``. Judges' themes: ``submissions_number`` to
  ``submission_count`` and ``ratings_number`` to ``rating_count``. Authors
  in ``/api/v1/authors`` and in submissions and submission sets: ``dob`` to
  ``date_of_birth``. Payments in ``/api/v1/payments``: ``submissionset`` to
  ``submission_set``, and the filter ``?submissionset__in=`` to
  ``?submission_set__in=``.
* The API sends no CORS headers; the frontend calls it from the same origin.
* A theme's ``max_photos`` is from 1 to 100, which the contest admin and
  ``/api/v1/themes`` check and ``backend/openapi.yaml`` declares for the
  themes in ``/api/v1/themes``, ``/api/v1/contests`` and
  ``/api/v1/judging/contests``.
* ``backend/openapi.yaml`` describes the API, generated with the PostgreSQL
  backend's integer bounds; the backend serves no schema at runtime. Its
  security scheme ``tokenAuth`` is the HTTP ``bearer`` scheme.
* Every contest endpoint answers for the site of the request's host name
  only, whatever the caller's role. A contest of another site, and its
  submissions, submission sets, payments, ratings, results, statistics and
  authors, answer 404 or are left out of lists; the judging lists answer 403
  to a judge of another site's contests only; an upload to another site's
  theme answers 400 as an unknown theme does, and an ``Idempotency-Key``
  of the caller's upload to another site answers 400. A contest created
  through ``POST /api/v1/contests`` belongs to the request's site. The
  activation, password-reset and existing-account emails, and the upload
  confirmation, link to the site they are about instead of always to
  ``ROLA_FRONTEND_URL``.
* ``POST /api/v1/files`` accepts a photograph of up to 10,485,760 bytes
  with a long edge of up to 6,000 px, instead of 5,242,880 bytes and
  3,500 px.
* A contest has four photograph limits, each an integer of at least 1 or
  ``null`` when unset: ``max_file_size`` in bytes, and ``min_long_edge``,
  ``max_long_edge`` and ``min_short_edge`` in pixels. ``/api/v1/contests``
  reads them, and ``POST`` and ``PATCH`` there write them until the contest
  starts, as the entrant details; the judges' contests leave them out. An
  unset maximum is the upload's hard limit, 10,485,760 bytes or 6,000 px,
  which no limit may exceed, and neither minimum may exceed the maximum
  long edge; a value that breaks either rule answers 400 under its field.
  Existing contests get a minimum long edge of 2,500 px, which the
  upload form asked for until now; new contests start without limits.
* ``POST /api/v1/submission-sets`` and ``PUT /api/v1/submission-sets/{id}``
  answer 400 under ``files`` when a photograph that the request newly
  enters breaks one of the contest's limits, with one message per broken
  limit that names the photograph's id, its measure and the limit, such as
  "Photograph 12 has a long edge of 2,000 px; this contest needs at least
  2,500 px.". The photographs that an entry already holds are not checked
  again. ``POST /api/v1/files`` still checks only the hard limits.

Interface changes
-----------------

* Organizers set a contest's photograph limits, the largest file size, the
  minimum and maximum long edge and the minimum short edge, each optional,
  until the contest starts. The upload form shows the contest's limits and
  refuses a photograph outside them before uploading it, instead of the
  same limits for every contest.
* A photograph may be up to 10 MB with a long edge of up to 6,000 px,
  instead of 5 MB and 3,500 px, unless its contest sets lower limits.
* The results page lists the contests whose results are published, the
  latest published first, each linking to its results. It used to say only
  to open the results from the contest, and nothing linked to them once a
  contest had ended.
* Every email is written in the account's language, English or Slovenian:
  the activation email in the language of the registration, and the
  password reset, the email to an address that registers again and the
  upload confirmation in the language that the account last used in the
  app. While the app has not reported one, the password reset and the email
  to an address that registers again are in the language of the page that
  sent the request, and the upload confirmation in English. All emails used
  to be in English.
* Every upload is confirmed by email to the account, with a link to the
  page that edits the entry and a link to the list of entries. Only contests
  with a confirmation email chosen in the Django admin used to send one, with
  the text written there; those emails and the contest setting are removed.
* Every page has the design system's look, with Inter and DM Mono served
  from the site instead of Roboto. The product is named "Rola" in the
  header and in each page's title, which also names the page.
* On a phone, the main navigation is a tab bar fixed to the bottom of the
  screen, and the upload page hides both bars and brings its own header and
  submit bar.
* The header offers both languages side by side. Request errors, upload
  validation, notifications and several page texts that were in English
  only are translated, and the page's ``lang`` follows the chosen language,
  so screen readers pronounce Slovenian text as Slovenian.
* A language chosen in the header is kept in the browser and, when signed
  in, saved to the account; after a login every device shows the account's
  language, also over a choice made while signed out. Until a language is
  chosen, the interface follows the browser's languages, also when they
  change. The ``lang`` query parameter and cookie no longer choose the
  language. A language that an earlier version kept in the browser becomes
  the account's language at the next login; signed out, the interface
  follows the browser until a language is chosen again.
* Pages have main, banner and navigation landmarks, a skip link and one
  ``h1``, and focus moves to the main content after navigation.
* An API request without an answer fails after 30 seconds with its own
  message instead of waiting forever. A photograph upload has no time limit.
* An unknown address shows "Page not found" instead of an empty page, and a
  page that fails to render shows an error with Reload instead of a blank
  window.
* Dates read "15. 11. 2026" in Slovenian and "15 Nov 2026" in English, and
  the contest list and contest page show the days left to enter.
* Email fields are of type email, so a phone shows its email keyboard and
  the browser refuses an address without "@". The school lookup opens on
  focus and says in words that it is loading. The date of birth is entered
  as day, month and year instead of in a calendar.
* The upload page shows each photograph's size in pixels, how many
  photographs are chosen per theme and the rules a file must meet.
* The upload page shows each theme's photographs as a grid of large square
  cards, two to a row on a phone and up to four on a wide screen, instead of
  one 64 px row per photograph. An empty card opens the file picker, and a
  chosen photograph opens a preview with its pixel size, file name, Change
  and Remove.
* Each theme on the upload page takes several photographs at once, from
  its Add photos button or dropped on the theme, and fills its empty slots
  in order; a photograph dropped on a card goes into that slot, the rest
  into the empty slots after it, then before it. The theme says how many did
  not fit.
* Dialogs dim the page behind them with the viewing grey and lose their
  outline.
* A single photograph chosen on the upload page takes its title from its
  file name, unless the entrant wrote one or the name is one a camera or
  app gave, such as ``IMG_1234.jpg``. A title taken from the file name
  changes with the photograph.
* Entrants edit their entries while the contest accepts entries: Edit on
  the Edit submissions page opens a form like the upload form with the
  author's details, titles, descriptions and photographs filled in, where
  a photograph can be changed or removed and new ones added. "Save changes"
  saves the author's whole entry in the contest and returns to the list.
  Edit used to be unavailable, with a note to delete the entry and upload it
  again.
* Results mark awards with an award mark and the award's name instead of
  gold, silver and bronze row backgrounds, and accepted entries with a check
  and the word. Only an accepted entry's title is a link; whole rows are no
  longer clickable.
* The admin's paid toggle is a checkbox named after the author, and says
  "Paid" or "Not paid" on a phone, instead of a money icon in one of two
  colours. A submission set shows its photographs as thumbnails that link
  to the full files.
* A notification pauses its five seconds while the pointer is over it or
  focus is inside it.
* The judge's theme list shows each theme's progress, and the gallery shows
  each photograph's number and the judge's score as a figure instead of ten
  stars.
* The judge's scoring view takes the whole window. It has ten score keys,
  typed as the digits 1 to 9 and 0 for 10, Clear and Backspace to remove a
  score, Previous and Next, a filmstrip of the theme's photographs and a
  "Scored n / total" counter. Scoring a photograph no longer moves to the
  next one. The single-key shortcuts can be switched off, a choice the
  browser keeps, and are ignored while Ctrl, Alt or Meta is held or focus is
  in a text field.
* The app can be installed to a home screen. Offline, it opens to its shell
  with a notice instead of the browser's error page. Online, a reload or a
  new visit shows a new version at once, and a page that was open before the
  release announces the new version with a Reload prompt instead of being
  reloaded by itself.
* The interface has a dark theme. It follows the device, and the account
  menu's "Appearance" offers System, Light and Dark, a choice the browser
  keeps. The judge's scoring view looks the same in both.
* A contest's notice and confirmation text are shown in the interface's own
  colours and type. ``<style>`` and ``<font>`` elements, inline SVG and
  MathML, and the ``class``, ``data-`` and colour attributes in them are
  dropped. Of an inline style only alignment, weight, italics, the underline,
  width, an image's height, spacing, vertical alignment, white-space handling
  and list markers are kept.
* A contest's notice and confirmation text stay inside their place on the
  page: their margins and padding can no longer spread them, or a link in
  them, over the rest of it.
* Organizers and superusers find "Organize contests" in the account menu.
  It lists the contests they manage with each one's stage, its number of
  themes and its next key date, and the contests with published results
  under "Past contests". "New contest" creates a contest in four steps,
  listed above them: its details (the title, the description, the three
  dates in the browser's time zone, and what the upload form asks of
  entrants), its themes, at least one, its notice and confirmation, which
  are optional, and a review of them all, where each part has an Edit
  button that goes back to its step. Next checks a step before the next
  one, Back keeps every value, and nothing is sent until "Create contest"
  on the review creates the contest and its themes with one request and
  opens the contest's overview. What the server refuses is shown at the field
  or theme it names, on the first step that has one. The browser asks
  before it leaves the page while anything is entered. Another account
  that opens the section's pages is told that they are for organizers
  only.
* Each contest in the organizer's list opens its overview, which shows the
  contest read-only: its stage and next key date, a link that opens its
  public page in a new tab, the totals of photographs, submissions,
  authors, with the accounts that entered them when the two differ, and
  paid submission sets, the entries per theme when the contest has more
  than one, the submissions per day from
  the start as a bar chart that can also be read as a table, the judges
  and their ratings against those expected once judging starts, the
  authors page by page with their club or school, their photographs per
  theme when there is more than one, and whether they paid, and the
  contest's details, themes and texts. "Edit contest" opens the contest's
  edit page, whose heading reads "Edit:" before the title and which links
  back to the overview. The overview and the new contest page link back to
  the organizer's list of contests.
* The overview's authors can be searched by name, club or school and
  filtered by payment. The filters stay in the overview's address, so the
  way back from an author restores them, and "Clear filters" shows every
  author again when none match. Each author's name opens their entries in
  the contest, read-only: their club, school and mentor, their submissions
  under each theme in the contest's order with the title, the description
  and the photographs, which open in a new tab, a series together, and
  their uploads with the time each came in, its photographs and whether it
  is paid, not paid or has no payment.
* The edit page's Details tab changes the title, the description, the
  dates and the entrant details. A date can change until it is reached;
  the end and publish dates only to a moment in the future, the start date
  also to one that has passed, which opens entries at once. The entrant
  details can change until the contest starts. The page shows what its
  stage keeps fixed as read-only, with the reason, and a save sends only
  the changed values.
* The edit page's Themes tab adds, renames and removes a contest's
  themes and sets each one's number of photographs and whether it is a
  series, and saves every change at once: "Save changes" sends the whole
  list with one request, and Discard goes back to the stored themes. A
  removed theme stays in the list, struck through, with Undo until the
  save, and the line above the buttons counts the unsaved changes and the
  themes that the save deletes. The tab offers only what the contest's
  stage allows: everything before the contest starts, adding, renaming and
  a higher number of photographs while entries are open, and renaming
  after they close. What the server refuses is shown at the theme it
  names, and the browser asks before it leaves the page while a change is
  unsaved.
* The edit page's Texts tab edits the notice and the confirmation as
  HTML, in every stage, each beside a preview that shows it as the contest's
  pages will. A save sends only the changed texts, and a field whose HTML
  the server cleaned shows the stored HTML and says so.

Deployment changes
------------------

* ``compose.yaml`` runs the development stack and ``compose.production.yaml``
  the production stack; ``docker-compose.yml``, the frontend's own Compose
  file and ``deploy/`` are removed. The files name their Compose projects
  ``rola-development`` and ``rola-production``, so the production volumes
  are ``rola-production_db``, ``rola-production_media`` and
  ``rola-production_static``. ``.env.example`` sets
  ``COMPOSE_FILE=compose.production.yaml``, so on the server ``docker
  compose`` uses the production stack without ``-f``.
* ``compose.tunnel.yaml``, merged after ``compose.production.yaml``,
  publishes the site through a Cloudflare Tunnel instead of a TLS terminator
  on the server. Its cloudflared service needs ``TUNNEL_TOKEN`` and reaches
  the frontend only, and with it the frontend's port is not published on the
  host, as "Cloudflare Tunnel" in ``docs/deployment.rst`` describes.
* Gunicorn serves the backend instead of Daphne. Redis, Channels, the backup
  worker and the backup feature are removed.
* The images run PostgreSQL 18.7 (from 12), Python 3.14.10, Node.js 26.13.1
  for the build, and nginx 1.30.6. Both application containers run as
  non-root users.
* The production backend image declares ``/storage/static`` as a volume, so
  a volume mounted there, such as an ECS Fargate task volume, starts owned
  by the application user; Compose already mounts the ``static`` volume
  there.
* nginx listens on port 8080, published on ``127.0.0.1`` only, and serves the
  frontend, media and static files itself; the separate proxy image is gone.
  It passes ``/api`` and ``/django-admin`` to Django, so the Django admin,
  with the contest download, is reachable from the internet; the proxy in
  ``deploy/nginx`` passed neither the admin nor the download. The Django
  admin login shares the API login's rate limit.
* The database is no longer published on port 5432 of every interface, where
  the old stack accepted connections without a password. The production stack
  publishes no database port; reach the database with ``docker compose exec
  db psql``.
* The database starts from new migrations. A database with the old migration
  history is refused, and the data moves with the transfer procedure.
* The apps have new labels, and their tables new names: ``drf_user_*``
  becomes ``accounts_*``, ``core_*`` becomes ``contests_*`` (contests,
  themes, institutions) or ``entries_*`` (authors, submission sets,
  submissions, files), ``payment_payment`` becomes ``payments_payment`` and
  ``rating_*`` becomes ``judging_*``. Constraint, index and sequence names
  follow the new labels, and the Django admin groups its models under
  Accounts, Contests, Entries, Payments and Judging. The transfer procedure
  maps the old names to the new ones.
* A ``migrate`` service runs ``migrate``, ``createcachetable`` and
  ``collectstatic`` on every start, before the backend. The ``rola_cache``
  table is required, and the backend health check fails without it.
* New optional variables: ``ROLA_CSRF_TRUSTED_ORIGINS``, and
  ``ROLA_SMTP_HOST`` and ``ROLA_SMTP_PORT``, which default to the SES
  endpoint in eu-west-1 on port 465 that the previous deployment had built
  in. The backend image sets ``ROLA_MEDIA_ROOT`` and ``ROLA_STATIC_ROOT``.
* New required variables: ``ROLA_FRONTEND_URL``, ``ROLA_NUM_PROXIES`` and
  ``VITE_SENTRY_DSN``, and ``ROLA_AWS_REGION_NAME`` when ``ROLA_USE_S3`` is
  on. The production stack also requires ``ROLA_SECRET_KEY``,
  ``ALLOWED_HOSTS`` and ``ROLA_POSTGRESQL_PASSWORD``.
* With ``ROLA_USE_S3``, ``ROLA_AWS_ACCESS_KEY_ID``,
  ``ROLA_AWS_SECRET_ACCESS_KEY`` and ``ROLA_AWS_S3_ENDPOINT_URL`` are
  optional.
* Removed variables: ``ROLA_REDIS_*``, ``ROLA_BACKUP_AWS_*``,
  ``ROLA_STATIC_URL`` and ``ROLA_MEDIA_URL`` (static files and photographs
  are served under ``/static2/`` and ``/media/``, or from the buckets with
  S3), and the frontend's ``REACT_APP_BASE_URL``.
* Boolean variables still take ``true``, ``false``, ``1``, ``0``, ``yes``,
  ``no``, ``on`` and ``off`` in any letter case, but an empty value, which
  meant false, and ``y``, ``t``, ``n`` and ``f`` now stop the backend; leave
  unused booleans unset.
* ``ROLA_DISABLE_PASSWORD_VALIDATORS`` is read as a boolean; any non-empty
  value, even ``false``, used to turn the password validators off.
* Outside debug mode, the backend redirects HTTP to HTTPS, sets secure
  cookies and sends HSTS for one year. It trusts ``X-Forwarded-Proto`` only
  with ``ROLA_TRUST_PROXY`` and ``X-Forwarded-Host`` only with
  ``ROLA_USE_X_FORWARDED_HOST``, and takes client addresses from
  ``X-Forwarded-For`` according to ``ROLA_NUM_PROXIES``. A counted entry
  that is not a bare IP address fails the limited requests with 500, as
  "Client addresses" in ``docs/deployment.rst`` describes.
* Outside debug mode and without SES, email is discarded instead of printed
  to the log.
* Sessions are stored in the database instead of Redis.
* Activation and password-reset links that the previous deployment sent no
  longer work, because Django now signs them with SHA-256 instead of SHA-1.
  An account that registered before the transfer and was not activated can
  register again, which sends it a password-reset link that also activates
  it; the transfer procedure shows how to send a new activation link on
  request.
* S3 media URLs are signed with SigV4 for ``ROLA_AWS_REGION_NAME``.
* S3 static file URLs are no longer signed, so the Django admin's stylesheets
  can load their icons. The static bucket needs a bucket policy that allows
  public reads, as "Maintenance" in ``docs/deployment.rst`` describes; the
  media bucket stays private.
* With ``ROLA_USE_S3``, ``ROLA_AWS_STATIC_STORAGE_BUCKET_NAME`` is optional.
  Unset or empty, static files stay in the ``static`` volume, which nginx
  serves under ``/static2/``, while photographs still go to the media bucket.
* nginx sends ``X-Frame-Options``, ``X-Content-Type-Options``,
  ``Referrer-Policy`` and a ``Content-Security-Policy`` that allows scripts
  from the site's own origin and inline scripts with a nonce that is new for
  every response, hides its version, caches hashed assets for a year, sends
  the application page with ``Cache-Control: no-store`` and answers its
  revalidation with the page instead of 304, and answers 404 for a missing
  asset instead of serving the application. A proxy or CDN that adds
  scripts to the pages must copy the nonce onto them, as Cloudflare's
  JavaScript Detections do, and must not cache the pages, as "HTTPS and
  headers" in ``docs/deployment.rst`` describes.
* The frontend build includes a service worker, ``/sw.js``, and a web app
  manifest, ``/site.webmanifest``, so browsers can install the site, which
  needs HTTPS. The worker stores only the app's own scripts, styles, fonts,
  icons, the manifest and ``index.html``. It gets the app's pages from
  nginx, and answers with the stored ``index.html`` only when nginx cannot
  be reached, except for ``/api``, ``/django-admin``, ``/media``, ``/static2``, ``/assets`` and
  file paths, which it leaves to the server. API responses and photographs
  always come from the network. A page that was open before a release keeps
  its version until the person presses Reload in the prompt, as "Releases
  and the service worker" in ``docs/deployment.rst`` describes.
* nginx serves ``/sw.js`` and ``/site.webmanifest`` with ``Cache-Control:
  no-cache``, the manifest as ``application/manifest+json``, and answers 404
  for a missing file at the root, such as an icon, instead of serving the
  application.
* The frontend makes no request to Google Fonts.
* The frontend container passes ``/api`` and ``/django-admin`` to
  ``ROLA_BACKEND_ADDRESS``, which defaults to ``backend:8000``, the Compose
  service, so a container outside Compose can reach the backend at another
  address, such as ``127.0.0.1:8000`` in an Amazon ECS task. The container
  writes that configuration when it starts, so it no longer starts on a
  read-only root file system without a writable ``/etc/nginx/conf.d``, and
  stops when ``ROLA_BACKEND_ADDRESS`` is empty or its configuration does not
  name that address.
* nginx keeps idle connections open for 140 seconds instead of 65, so that a
  load balancer with an idle timeout of up to 130 seconds in front of it does
  not get sporadic 502s, and compresses assets for requests that a CDN
  forwards with a ``Via`` header, which it used to send uncompressed.
* nginx no longer logs a request for a missing file as an error, which named
  the ``Referer`` and with it the token of a password-reset page.
* nginx accepts uploads of up to 11 MiB; the previous proxy stopped at 1 MiB.
  A TLS terminator in front must accept the same.
* The nginx and Gunicorn access logs leave out query strings and the
  ``Referer``, so activation and reset tokens are not logged.
* PostgreSQL logs an error without the failed statement and the error's
  detail, which hold the row's values, such as a participant's email
  address or password hash.
* The backend logs each contest that the API creates or changes to the
  container output, with the ids of the account and the contest and the
  names of the changed fields, but not their values.
* Gunicorn runs ``WEB_CONCURRENCY`` workers, 2 by default, and ends a
  request after 120 seconds; Daphne had no time limit.
* The frontend reports errors to the Sentry DSN given at build time and sends
  no headers, cookies, request bodies or query strings with them.
* The contest download in the Django admin builds its archive in a
  temporary file instead of in memory, so the backend needs as much free
  disk as the archive instead of as much memory. nginx waits 120 seconds for
  it, the TLS terminator must wait as long, and nginx keeps up to 4 GiB of it
  on disk, so a slow browser does not hold a Gunicorn worker.
* ``manage.py exportcontest`` writes a contest's archive to a file on the
  server, with no time limit, for a contest whose download does not
  complete, as "Contest downloads" in ``docs/deployment.rst`` describes.
* ``manage.py deleteorphanphotos`` deletes uploads that no submission holds
  and stored photographs and thumbnails that no upload references, once they
  are a day old. Run it weekly, as "Maintenance" in ``docs/deployment.rst``
  describes; abandoned uploads used to stay stored indefinitely.
* Superusers mark accounts as organizers in the Django admin's account list,
  where every other account field is read-only and accounts cannot be added
  or deleted or get a password, groups or permissions. An account's language
  is shown there read-only. Only superusers see the accounts there, whatever
  permissions a staff account has.
* Superusers assign organizers to a contest in its Django admin page, from
  the accounts marked as organizers. A staff account that is not a superuser
  sees only the contests it organizes there, while it is marked, and changes
  only their header image; it can no longer add or
  delete contests, or change their other fields or themes, and only
  superusers see the submissions and photographs there. The transfer marks
  the staff accounts that created contests as their organizers. An account
  cannot organize and judge the same contest: the contest admin refuses a
  judge of the contest as its organizer, and saving a judge of a contest
  that the account organizes fails.
* The contest admin cleans a contest's notice and confirmation text with nh3
  when it saves the contest. It keeps prose elements without ``h1``, forms
  or embedded content, absolute ``http``, ``https`` and ``mailto`` URLs, and
  typographic inline styles, as "Contest content" in
  ``docs/deployment.rst`` lists. A text stored earlier is cleaned the next
  time its contest is saved.
* CI no longer publishes images for the Compose deployment, which builds
  them on the server.
* ``infra/`` holds an OpenTofu configuration for AWS in ``eu-central-1``:
  the state bucket, what exists once per account, and a dev and a
  production stack, each CloudFront on the Free plan in front of a load
  balancer, ECS on Fargate, RDS PostgreSQL 18, S3 and SES, in its own VPC.
  It is applied by hand, as ``docs/aws.rst`` describes.
* The production database on AWS is encrypted with a customer managed key.
* The production media bucket on AWS keeps earlier versions of the
  photographs for 30 days.
* The monthly AWS budget is 150 USD, tax included.
* The AWS account has a CloudTrail trail of management events, kept for 365
  days.
* An AWS stack can serve host names outside its zone as extra sites, each
  through its own CloudFront distribution, web ACL, certificate and plan in
  front of the same load balancer, as "Extra sites" in ``docs/aws.rst``
  describes. The owner of such a host name can delegate it to a hosted zone
  of the environment, in which OpenTofu writes the site's records, first
  pointing at the server that the site moves from and, after the cutover,
  at the site.
* CI publishes the backend and frontend production images of the head
  commit of every push to ``main`` that passes its checks, for
  ``linux/arm64``, to Amazon ECR, tagged with the commit's full SHA. A
  commit that was not the head of a push has no images. The publish job's
  first attempt fails if the tag already exists, and forks never publish.
* The ``deploy`` workflow, started by hand, deploys a published release to
  the dev or production stack with ``infra/scripts/deploy.sh``, which also
  runs from a laptop. It runs the migrations as a one-off task, rolls the
  service out, then registers the job family, and tags the images
  ``release-<env>-<sha>``. The registry keeps the newest 10 production
  releases and the newest 60 tagged images; a dev release tag does not
  keep an image longer. Production deploys wait for a reviewer's approval.
* The image publish role trusts only ``build.yml``, and each deploy role
  only ``deploy.yml``, as they are on ``main``.
* The AWS stacks keep the containers' output in a CloudWatch log group per
  stack for 7 days, which no role of the configuration may read, and keep
  the database password and the Django secret key out of the OpenTofu state.
* Dev is off by default: ``tofu apply -var running=true`` in
  ``infra/envs/dev`` switches it on, and a plain ``tofu apply`` removes its
  load balancer, scales its service to zero and stops its database.
* One deployment serves additional sites under their own host names: a
  superuser adds each in the Django admin before its host name goes into
  ``ALLOWED_HOSTS``, as "Additional host names" in ``docs/deployment.rst``
  describes. A host name without a site shows the main site's contests.

Fixes
-----

* Logging out expires the login token on the server. It used to remove the
  token only from the browser's storage, so a copy of it kept working until
  it expired. A session that ends in another way (expiry, a token that the
  server rejected, a logout in another tab) sends no request.
* After an upload, opening another upload form in the same tab no longer
  jumps to the confirmation page.
* A failed upload releases the upload button and says that it failed, and an
  upload without photographs asks for one.
* An upload form in progress, with its photographs, survives a new login.
* An upload stops when another account signs in, in any tab, before it
  finishes, instead of sending the rest of the photographs and the author's
  details as that account.
* When a retried upload finds that the server had stored the earlier
  attempt after all, it says so and points to Edit submissions: changes
  made to the form since the lost response were not applied.
* Retrying an upload whose response was lost no longer enters its
  submissions a second time: every attempt from one upload form sends the
  same ``Idempotency-Key``.
* An upload or a submission delete that the server refuses because the
  contest has closed says so. A refused delete used to show a permission
  error, or nothing once the reload no longer listed the contest.
* A photograph removed or replaced in the upload form while it was still
  being read no longer comes back into the form when the read finishes.
* A photograph the browser cannot read, such as HEIC data saved as ``.jpg``,
  shows "Invalid file." in the upload form as soon as it is chosen. The form
  used to ignore it silently and keep the photograph chosen before.
* Clearing a title, or a series description, in the upload form no longer
  lets the upload through without it while photographs are selected.
* The upload form asks for the photo club when the contest requires it,
  instead of marking the field as required and uploading without it.
* A page that needs a login reloads when another account signs in, in any
  tab, instead of keeping the previous account's submissions, photographs
  and author details on screen.
* Public pages such as the contest list load without a login when the server
  has revoked the stored session, for example after a password change on
  another device, instead of failing once until the page is reloaded.
* A browser that blocks site data for the site shows the public pages, such
  as the contest list and results, instead of a blank page. Logging in there
  says that signing in needs site storage.
* A payment change in the admin submission list that finishes after the
  admin has moved to another page no longer shows every submission set on
  that page as unpaid.
* A jury gallery or rater link whose theme is not in the linked contest says
  that the content is no longer available instead of loading forever.
* A rating that finishes saving after the judge has left the rater no longer
  moves the next rater on, past a photograph or onto a spinner that never
  ends.
* The rater ignores a rating entered while the previous one is still being
  saved. Both used to be sent, and the server could store the earlier one
  last, after the rater had moved on as if the later one were stored.
* Holding a digit key in the rater rates only the photograph on screen. The
  key's repeats used to rate each following photograph the same, before the
  judge had seen it.
* The rater and the jury theme overview show every photograph of a series.
  They used to show only the first six, so a judge rated a longer series
  without seeing the rest.
* The rater reloads a theme's photograph links when a photograph fails to
  load, at most once a minute, and stays on the shown submission. Links to
  photographs in S3 expire an hour after the rater loads them, so a longer
  judging session used to show broken photographs until the page was
  reloaded.
* Deleting a submission or a submission set also deletes its photographs
  and thumbnails from storage, and so does deleting a contest or a theme in
  the Django admin.
* Stored photographs keep only the metadata that displaying them needs: the
  JFIF header, the colour profile, the Adobe colour transform and the EXIF
  orientation. The camera owner, copyright holder, GPS position and other
  EXIF tags, XMP and IPTC data, comments, embedded thumbnails and further
  pictures used to be stored as uploaded, and a comment was copied into the
  thumbnail, so judges could read the author's name and, after publication,
  anyone where a photograph was taken. ``manage.py stripphotometadata``
  strips photographs and thumbnails stored before; the transfer runs it.
* Thumbnails show photographs upright. A photograph whose EXIF orientation
  turns it for display, as phones store portrait photographs, used to get a
  thumbnail on its side, so the jury's theme gallery showed it sideways.
  Thumbnails made before are not turned upright.
* The jury view ignores late rating responses for a photograph it has already
  left.
* The jury gallery and rater show a theme only once they have loaded it:
  nothing from the theme opened before, no rating during the load, and
  neither the result nor the error of a load the judge has left.
* Contest notices and the confirmation text shown after an upload are
  sanitized: scripts, iframes, embedded objects, event-handler attributes
  and ``javascript:`` links are removed. Links that open in another window
  keep their ``target`` and get ``rel="noopener noreferrer"``. The
  confirmation text's scripts used to run in the site's origin, where they
  could read the entrant's login token. The PayPal buttons were set up by
  such scripts and are gone for now; the rest of the text still shows.
* Photograph file names with quotes or non-ASCII letters upload correctly.
* Screen readers hear the upload form's photograph preview as "Selected
  photograph" or "No photograph selected" instead of "Missing", and the
  preview and the file input are named in the interface language.
* Reset emails show names and the application name as written instead of
  with HTML escapes such as ``&amp;``.
* Theme results sort names in Slovenian alphabetical order and highlight an
  author's row only in the theme of the author's reward.
* The theme results page says "No published results." for a theme that has
  no results yet or whose contest's results are not published. It used to
  show an error.
* The Django admin index no longer fails for an account without a first name.
* The Django admin's submission list and pages no longer fail when a
  submission has no title.
* A contest's notice and confirmation text are optional, and the page shown
  after an upload shows a default confirmation text when the contest has
  none. The Django admin refused to save a contest without them, and the
  form for a new contest does not offer the confirmation text, so a new
  contest could not be saved again until an organizer wrote one.
* The contest download sends a logged-out organizer to the Django admin
  login, instead of to a page that does not exist. After logging in, the
  organizer lands on the contest's admin page and presses Download again.
* A login with the old password that overlaps a password change or reset is
  refused. It used to receive a token that outlived the change, and an
  account whose stored hash the login upgraded got its old password back.
* A password change in the Django admin expires the account's login tokens
  and invalidates its outstanding reset links, as a password reset does; both
  used to stay valid. Its attempts count against the login limit,
  which they used to bypass.
* The activation email greets with "Hello!" instead of the first name given
  at registration. Anyone can register any address, so that name could put a
  stranger's text and links into a genuine mail from the platform.
* The jury theme overview says "No published results." for a theme without
  published results. It lists only published results, and used to show an
  empty page before the contest's results were published.
* The page footer stays below the rater. The rater was laid over the page,
  so the footer was drawn behind the photographs, the description and the
  rating stars whenever they reached below the first screen.
* On a narrow screen, such as a 360 or 390 pixel wide phone, no page is
  wider than the screen. The header's buttons used to widen every page past
  it, so the account menu was cut off and the page scrolled sideways.
* A published series shows all of its photographs. The results used to drop
  every photograph after the sixth.
* The list of an entrant's submissions says in a line under the table, in
  both languages, that editing an entry is not available yet and how to
  change one. It used to say "Not jet available." in an English tooltip that
  only a mouse pointer could open.
* The upload form's message for a large photograph reads "Long edge should
  not exceed 3500px." instead of "Longe edge …".
* The admin's paid toggle has a name. It was an unnamed checkbox, which a
  screen reader announced without saying whose payment it changed.

Development changes
-------------------

* The backend is one ``rola`` distribution declared in
  ``backend/pyproject.toml`` and locked in ``backend/uv.lock``. Its packages
  ``rolca``, ``drf_user`` and ``utils`` become the apps ``rola.accounts``,
  ``rola.contests``, ``rola.entries``, ``rola.payments`` and
  ``rola.judging``, with ``rola.common`` for shared code and ``rola.config``
  for the settings, so ``DJANGO_SETTINGS_MODULE`` is
  ``rola.config.settings``. The tests are in ``backend/tests``. Ruff replaces
  black, flake8, isort and pydocstyle, and tox is gone.
* The frontend builds with Vite instead of Create React App, and npm with a
  lockfile replaces yarn. Its package is ``rola-frontend`` instead of
  ``rolca-ui``, and ``frontend/src`` is organized into ``app``, ``shared``
  and one directory per feature.
* The frontend is built on Rola's design system in ``frontend/src/design``
  and a component kit on React Aria Components in
  ``frontend/src/shared/ui``; MUI, Emotion, the MUI date pickers, Roboto and
  luxon are removed. ``npm run tokens`` generates ``tokens.css`` from
  ``tokens.json``, and ``npm run build`` fails while it is out of date.
* The frontend tests run as two Vitest projects: ``app`` under jsdom, and
  ``scripts`` under Node.js for the build scripts and the Vite
  configuration.
* New development dependencies: ``vite-plugin-pwa``,
  ``workbox-precaching`` and ``workbox-routing``, which build the service
  worker.
* The Django settings ``DRF_USER_*`` are named ``ACCOUNTS_*``, and
  ``ROLCA_MAX_UPLOAD_SIZE`` and ``ROLCA_MAX_UPLOAD_RESOLUTION`` are
  ``ENTRIES_MAX_UPLOAD_SIZE`` and ``ENTRIES_MAX_UPLOAD_RESOLUTION``. The
  ``ROLA_*`` environment variables keep their names.
* The ``Makefile`` in the repository root runs the checks that CI runs.
* The backend requires Python 3.14 or later.
* Lockfile updates accept only releases at least 7 days old, except
  Dependabot's npm security updates.
* CI tests the backend on Python 3.14 and 3.15 against PostgreSQL 18.7,
  checks the frontend, the API contract, both images, the Compose files,
  the workflows and the Dependabot configuration, and runs weekly with the
  dependency audits. Dependabot proposes updates for
  every manifest.
* The wheel declares its licences as ``AGPL-3.0-only AND Apache-2.0 AND
  BSD-3-Clause``.
* ``make infra-fmt`` and ``make infra-validate`` check the formatting of
  ``infra/`` and validate its OpenTofu roots without AWS credentials. CI runs
  them with OpenTofu 1.13.9 in the ``infra`` job, outside ``make check``, and
  Dependabot proposes the OpenTofu provider updates.
* CI builds both images on x64 and arm64.
* ``make shellcheck`` lints the shell scripts with ShellCheck in Docker,
  outside ``make check``; CI runs it in the GitHub configuration job.
* ``make infra-test`` tests ``infra/scripts/deploy.sh`` against stand-ins
  for the AWS CLI, curl and sleep, with bash and jq and no AWS credentials;
  CI runs it in the ``infra`` job, outside ``make check``.
