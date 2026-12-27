"""Participant-defined rules shared with the independent schema checks."""

COUNT = dict(type="rule", parameters=[], predicate="sample-reports", steps=[
    dict(op="observe", role="response", test="distinct", key="respondent", subject="population",
         compare=dict(equal="count")),
])
WITNESSES = [
    dict(op="observe", test="shared", role="transcription", parent="manuscript"),
    dict(op="not", input=0),
    dict(op="open", condition=1, yes="independent-custody"),
    dict(op="and", left=1, right=2),
]
