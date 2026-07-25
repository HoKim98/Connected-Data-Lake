# Dependency-free statistics for the ePipe-over-CXL experiment suite.
# No numpy/scipy: every test is implemented from first principles so the
# analysis is fully reproducible on a bare Python 3 interpreter.
#
# Provides: descriptive stats, Student-t / normal CDFs via the regularized
# incomplete beta, t-based and bootstrap CIs, Welch's t-test, Mann-Whitney U
# (normal approx + tie correction), OLS linear regression with a slope t-test,
# Cohen's d, Wilson score interval and the rule-of-three for proportions.
import math


# ---------------------------------------------------------------- descriptive
def mean(xs):
    return sum(xs) / len(xs)


def variance(xs, ddof=1):
    n = len(xs)
    if n - ddof <= 0:
        return float("nan")
    m = mean(xs)
    return sum((x - m) ** 2 for x in xs) / (n - ddof)


def stdev(xs, ddof=1):
    return math.sqrt(variance(xs, ddof))


def quantile(xs, q):
    # linear interpolation (type-7, same as numpy default)
    s = sorted(xs)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def median(xs):
    return quantile(xs, 0.5)


def cv(xs):
    m = mean(xs)
    return stdev(xs) / m if m else float("nan")


# ----------------------------------------------------- special functions
def _betacf(a, b, x):
    # Lentz's continued fraction for the incomplete beta (Numerical Recipes).
    MAXIT, EPS, FPMIN = 200, 3.0e-12, 1.0e-30
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < FPMIN:
        d = FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        de = d * c
        h *= de
        if abs(de - 1.0) < EPS:
            break
    return h


def betai(a, b, x):
    # Regularized incomplete beta I_x(a, b).
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbeta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    bt = math.exp(lbeta + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def t_cdf(t, df):
    # P(T <= t) for Student-t with df degrees of freedom.
    x = df / (df + t * t)
    ib = 0.5 * betai(df / 2.0, 0.5, x)
    return 1.0 - ib if t > 0 else ib


def t_sf(t, df):
    return 1.0 - t_cdf(t, df)


def t_ppf(p, df):
    # Inverse Student-t CDF via bisection (monotone).
    lo, hi = -1e4, 1e4
    for _ in range(200):
        mid = 0.5 * (lo + hi)
        if t_cdf(mid, df) < p:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def f_sf(f, d1, d2):
    # Upper-tail survival P(F > f) for an F(d1, d2) distribution.
    if f <= 0:
        return 1.0
    x = d2 / (d2 + d1 * f)
    return betai(d2 / 2.0, d1 / 2.0, x)


def normal_cdf(z):
    return 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))


def normal_sf(z):
    return 1.0 - normal_cdf(z)


# --------------------------------------------------------- confidence intervals
def ci_mean_t(xs, conf=0.95):
    n = len(xs)
    m = mean(xs)
    if n < 2:
        return (m, m)
    se = stdev(xs) / math.sqrt(n)
    tc = t_ppf(1.0 - (1.0 - conf) / 2.0, n - 1)
    return (m - tc * se, m + tc * se)


def bootstrap_ci_mean(xs, conf=0.95, iters=20000, seed=12345):
    # Deterministic percentile bootstrap (seeded LCG; no external RNG).
    import random
    rng = random.Random(seed)
    n = len(xs)
    means = []
    for _ in range(iters):
        s = 0.0
        for _ in range(n):
            s += xs[rng.randrange(n)]
        means.append(s / n)
    means.sort()
    lo = means[int((1.0 - conf) / 2.0 * iters)]
    hi = means[int((1.0 + conf) / 2.0 * iters) - 1]
    return (lo, hi)


# ----------------------------------------------------------------- two-sample
def welch_t(a, b):
    # Welch's unequal-variance t-test. Returns dict with t, df, p_two.
    na, nb = len(a), len(b)
    ma, mb = mean(a), mean(b)
    va, vb = variance(a), variance(b)
    se = math.sqrt(va / na + vb / nb)
    if se == 0:
        return {"t": float("inf"), "df": float("nan"), "p_two": 0.0,
                "mean_a": ma, "mean_b": mb}
    t = (ma - mb) / se
    df = (va / na + vb / nb) ** 2 / (
        (va / na) ** 2 / (na - 1) + (vb / nb) ** 2 / (nb - 1)
    )
    p_two = 2.0 * t_sf(abs(t), df)
    return {"t": t, "df": df, "p_two": p_two, "mean_a": ma, "mean_b": mb}


def cohen_d(a, b):
    na, nb = len(a), len(b)
    sp = math.sqrt(((na - 1) * variance(a) + (nb - 1) * variance(b)) / (na + nb - 2))
    if sp == 0:
        return float("inf")
    return (mean(a) - mean(b)) / sp


def mannwhitney_u(a, b):
    # Mann-Whitney U with normal approximation + tie correction + continuity.
    na, nb = len(a), len(b)
    combined = sorted([(v, 0) for v in a] + [(v, 1) for v in b])
    # assign average ranks, track tie group sizes
    ranks = [0.0] * len(combined)
    i = 0
    tie_term = 0.0
    while i < len(combined):
        j = i
        while j + 1 < len(combined) and combined[j + 1][0] == combined[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1.0  # ranks are 1-based
        for k in range(i, j + 1):
            ranks[k] = avg
        t = j - i + 1
        tie_term += t ** 3 - t
        i = j + 1
    r1 = sum(ranks[k] for k in range(len(combined)) if combined[k][1] == 0)
    u1 = r1 - na * (na + 1) / 2.0
    u2 = na * nb - u1
    u = min(u1, u2)
    mu = na * nb / 2.0
    n = na + nb
    sigma = math.sqrt(na * nb / 12.0 * ((n + 1) - tie_term / (n * (n - 1))))
    if sigma == 0:
        return {"U": u, "z": 0.0, "p_two": 1.0}
    z = (u - mu + 0.5) / sigma  # continuity correction toward the mean
    p_two = 2.0 * normal_cdf(z) if z < 0 else 2.0 * normal_sf(z)
    return {"U": u, "U1": u1, "U2": u2, "z": z, "p_two": min(1.0, p_two)}


# ----------------------------------------------------------------- regression
def linregress(xs, ys):
    n = len(xs)
    mx, my = mean(xs), mean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((xs[i] - mx) * (ys[i] - my) for i in range(n))
    slope = sxy / sxx
    intercept = my - slope * mx
    yhat = [intercept + slope * x for x in xs]
    ss_res = sum((ys[i] - yhat[i]) ** 2 for i in range(n))
    ss_tot = sum((y - my) ** 2 for y in ys)
    r2 = 1.0 - ss_res / ss_tot if ss_tot else float("nan")
    df = n - 2
    s_err = math.sqrt(ss_res / df) if df > 0 else float("nan")
    slope_se = s_err / math.sqrt(sxx)
    slope_t = slope / slope_se if slope_se else float("inf")
    slope_p = 2.0 * t_sf(abs(slope_t), df)
    tc = t_ppf(0.975, df)
    return {
        "slope": slope, "intercept": intercept, "r2": r2,
        "slope_se": slope_se, "slope_t": slope_t, "slope_p": slope_p,
        "slope_ci95": (slope - tc * slope_se, slope + tc * slope_se),
        "n": n,
    }


# ----------------------------------------------------------------- proportions
def wilson_ci(k, n, conf=0.95):
    if n == 0:
        return (0.0, 1.0)
    z = t_ppf(1.0 - (1.0 - conf) / 2.0, 10 ** 6)  # ~ normal quantile
    phat = k / n
    denom = 1.0 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def rule_of_three(n, conf=0.95):
    # Upper 95% bound on an event rate when 0/n were observed.
    if conf != 0.95:
        # general form: 1 - (alpha)^(1/n)
        return 1.0 - (1.0 - conf) ** (1.0 / n)
    return 3.0 / n


def holm_bonferroni(pvals, alpha=0.05):
    # True step-down Holm: process hypotheses in ascending p-order; once one
    # fails to reject, ALL subsequent (larger-p) hypotheses are also retained.
    idx = sorted(range(len(pvals)), key=lambda i: pvals[i])
    m = len(pvals)
    out = [None] * len(pvals)
    failed = False
    for rank, i in enumerate(idx):
        thresh = alpha / (m - rank)
        rej = (not failed) and (pvals[i] < thresh)
        if not rej:
            failed = True  # step-down: stop rejecting from here on
        out[i] = {"p": pvals[i], "threshold": thresh, "reject": rej}
    return out


def log10_sf_t(t, df):
    # log10 of the upper-tail survival P(T > t). For moderate t use the exact
    # incomplete-beta; for large |t| where that underflows to 0, fall back to
    # the Mills-ratio normal asymptotic log-survival (a tight bound for the
    # t-tail at the df used here), so tiny p-values stay representable.
    sf = t_sf(abs(t), df)
    if sf > 1e-300:
        return math.log10(sf)
    z = abs(t)
    # log normal survival ~ log(phi(z)) - log(z); phi(z)=exp(-z^2/2)/sqrt(2pi)
    ln_sf = (-0.5 * z * z - 0.5 * math.log(2 * math.pi) - math.log(z))
    return ln_sf / math.log(10.0)
