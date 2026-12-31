# Plan, written before the score

- **Rules:** 2,877 Sigma rules that name at least one technique, in order of date. The oldest 64% were used to try methods and the next 16% to choose between them and to learn the chance shown. The newest 20% are set aside.
- **Seen before:** a first look at this data reported totals for three simple methods on the same newest 20%: the commonest technique was right on 13.7%, copying ten similar rules by title and description on 42.5% (60.9% in the top three), and by detection part on 28.6% (46.9%). I knew these totals. I did not look at the rules themselves, except for a check that no rule lacks an author or uses a withdrawn technique, and five picked for the demo by a fixed random seed.
- **Right:** a suggestion is right if it is one of the main techniques the rule's writer chose. Sub-techniques count as their main technique.
- **Main measure:** right in the top three, on the whole rule. **Second:** right first time.
- **Strongest rival:** a linear SVM on the same words. Others: copying similar rules, always the commonest.
- **Also reported:** the detection part only, the title only, and how often it is right when it says it is sure.
- **What I expect:** lower than on the older rules (59.9% first, 74.4% top three), and a small lead over the SVM that may be within chance.
