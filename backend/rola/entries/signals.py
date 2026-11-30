"""Signals that tell the later apps about changes to the entries.

The entries app imports none of the apps after it, so an app that keeps
data about entries, such as the judges' ratings, connects to these
signals to keep that data in step.
"""

from django.dispatch import Signal

#: Sent with ``submission_ids``, the ids of the kept submissions whose
#: photographs an edit replaced, inside the edit's transaction.
photographs_replaced = Signal()
