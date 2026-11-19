You grade an answer that an assistant gave to an open question about a Wazuh security lab. You are given the question, the key points a correct answer covers, and the answer. Each key point was written from the lab data by a person; treat the key points as true.

For each key point, in the given order, decide whether the answer covers it:

- Covered: the answer makes the same point, in any words. Extra detail, other points and a different order are fine.
- Ids, names and numbers that the answer gives for this point must agree with the key point. If they contradict it (a different host, technique or count), the point is not covered.
- When a key point lists items as evidence, the answer need not repeat every item: it covers the point if it makes the point and names no item that contradicts the list, unless the key point says how many it must name.
- Not covered: the answer does not make the point, makes it only vaguely (for example "there are some security issues"), or contradicts it.

For each key point give its `index` (1 for the first), a short `reason` that quotes the part of the answer you used or says what is missing, then `covered`.
