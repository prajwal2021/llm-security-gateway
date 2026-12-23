"""Session drift ("compounding context") detection.

`maths` holds the pure algorithm, `session` its atomic Redis state, `vectors`
the Qdrant collections, and `engine` wires them together.
"""
