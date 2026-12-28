"""Reader log schema adapter and scoring entry point.

The inference collector sliced ABCD using the permutation count (6), not the
option count (3). Thus it retained an unused fourth vocabulary column. The
first frozen scoring invocation stopped at its dimensions check, before any
scores were viewed. The prompts contain only A,B,C. Keep the logs and original
scoring modules untouched. Normalize only this dimension in the two readers.
Reranking is binary with two permutations and needs no correction.
"""
import calibration
import score
from common import check,require,save
from tasks import means


def reader_means(scores):
    require(len(scores)==6 and all(len(v)==4 for v in scores),"reader shape")
    return means([row[:3] for row in scores])


def compute():
    check("labels.lock.json")
    check("measurement.lock.json")
    old=score.means,calibration.means
    try:
        score.means=calibration.means=reader_means
        return score.evaluate(),calibration.grade()
    finally:
        score.means,calibration.means=old


if __name__=="__main__":
    a,b=compute()
    save("results.json",a)
    save("controls.json",b)
