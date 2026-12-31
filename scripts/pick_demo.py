"""Pick five set-aside rules for the demo with a fixed random seed. Done before scoring."""
import json
import random

from common import parts

new = parts()[2]
got = random.Random(88).sample(new, 5)
json.dump(got, open("src/attacktag/data/demo.json", "w"), ensure_ascii=False, indent=1)
print([(r["date"], r["title"]) for r in got])
