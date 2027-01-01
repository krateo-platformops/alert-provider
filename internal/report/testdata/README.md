# testdata

## parse.json.gz

The corpus `TestParseMatchesTheCorpus` (`golden_test.go`) holds `Parse` to, and `TestSanitizedOutputValidates`
(`schema_test.go`) validates against the RCA answer schema. A gzipped JSON list of 1568 cases: the inputs the
Python implementation's test suite passed, and seeded random ones (`hack/golden/generate.py`).

Each case is an object with these fields:

| Field | Meaning |
|---|---|
| `text` | The agent's raw answer, the input of `Parse`. |
| `ledger` | The tool results lifted off the A2A stream, the second input of `Parse` (`null` when there are none): a list of `{name, payload, failed}`. |
| `prose` | The prose `Parse` is expected to return: **the current behavior**. |
| `v2` | The fields `Parse` is expected to return: **the current behavior**. |
| `departure` | Only on a case whose expectation departs from the Python implementation's output: why, in one line. Several reasons are joined with `; `. |
| `python` | Only with `departure`: `{prose, v2}`, what the Python implementation gave for the same input, kept so the provenance is not lost. |

The test reads every expectation from this file and from nothing else. To port the expected outputs, read
`prose` and `v2`; to see where the port differs from Python, read the cases that have a `departure`.

### Departures

| Reason | Cases | What differs from `python` |
|---|---|---|
| `rootCause.category fitted to the Incident CRD enum (lowercased, or other)` | 209 | `rootCause.category` is lowercased when it is in the enum and `other` when it is not (the Incident CRD's category is an enum). |
| `non-finite rootCause.confidence dropped (Python clamped an infinity and kept nan)` | 10 | `rootCause.confidence` is left out, with `evidence.declaredConfidence` and the banner's "Confidence bounded to" clause that it takes along. |
| both of the above, joined with `; ` | 20 | Both. |
| `unusable applyAction.verb named by its length, not quoted` | 81 | What `missingContext` says of an unusable `applyAction.verb`: its length, or that it is missing or no text, and not the verb itself. |
| the first and the verb's | 38 | Both. |
| the second and the verb's | 1 | Both. |
| all three | 1 | All three. |

That is 360 cases of 1568. The set is closed: `documentedDepartures` in `golden_test.go` pins each reason and its
count, and a case with a `departure` must differ from its `python`, and one without must not carry `python`. A new
departure is a change to the corpus, to that table and to this file.

The inputs (`text`, `ledger`) of every case are those of the corpus before the departures were written into the file;
`generate.py` would rewrite the file in its old shape, with Python's output as the expectation, so regenerate only
to refresh the inputs and apply the departures again.
