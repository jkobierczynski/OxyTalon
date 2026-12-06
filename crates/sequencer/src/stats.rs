//! The few distributions the tests need: the upper regularized incomplete
//! gamma function, which gives chi-square p-values and (with `a = 1/2`) the
//! two-sided normal p-value.

/// `ln Γ(x)` for `x > 0` (Lanczos, g = 7, n = 9; about 15 digits).
fn ln_gamma(x: f64) -> f64 {
    const G: f64 = 7.0;
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        // Reflection.
        let pi = std::f64::consts::PI;
        return (pi / (pi * x).sin()).ln() - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let mut a = C[0];
    let t = x + G + 0.5;
    for (i, c) in C.iter().enumerate().skip(1) {
        a += c / (x + i as f64);
    }
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

/// `Q(a, x) = Γ(a, x) / Γ(a)`, the upper regularized incomplete gamma
/// function, for `a > 0`, `x >= 0`.
pub fn gamma_q(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    if x < a + 1.0 {
        1.0 - gamma_p_series(a, x)
    } else {
        gamma_q_fraction(a, x)
    }
}

fn gamma_p_series(a: f64, x: f64) -> f64 {
    let mut sum = 1.0 / a;
    let mut term = sum;
    let mut n = a;
    for _ in 0..1000 {
        n += 1.0;
        term *= x / n;
        sum += term;
        if term.abs() < sum.abs() * 1e-15 {
            break;
        }
    }
    (sum.ln() - x + a * x.ln() - ln_gamma(a))
        .exp()
        .clamp(0.0, 1.0)
}

fn gamma_q_fraction(a: f64, x: f64) -> f64 {
    // Modified Lentz.
    const TINY: f64 = 1e-300;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..1000 {
        let an = -(i as f64) * (i as f64 - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-15 {
            break;
        }
    }
    ((-x + a * x.ln() - ln_gamma(a)).exp() * h).clamp(0.0, 1.0)
}

/// The p-value of a chi-square statistic with `dof` degrees of freedom.
pub fn chi2_p(chi2: f64, dof: f64) -> f64 {
    if dof <= 0.0 {
        return 1.0;
    }
    gamma_q(dof / 2.0, chi2 / 2.0)
}

/// The two-sided p-value that `k` successes in `n` trials came from a fair
/// coin (normal approximation; `n >= 1`).
pub fn fair_coin_p(k: u64, n: u64) -> f64 {
    if n == 0 {
        return 1.0;
    }
    let n = n as f64;
    let z = (k as f64 - n / 2.0) / (n / 4.0).sqrt();
    // erfc(|z| / sqrt 2) = Q(1/2, z^2 / 2).
    gamma_q(0.5, z * z / 2.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    #[test]
    fn known_values() {
        // ln Γ(5) = ln 24.
        assert!(close(ln_gamma(5.0), 24f64.ln(), 1e-12));
        // Chi-square critical values: P(X > 3.841 | 1 dof) = 0.05,
        // P(X > 6.635 | 1) = 0.01, P(X > 30.578 | 15) = 0.01.
        assert!(close(chi2_p(3.841_458_8, 1.0), 0.05, 1e-6));
        assert!(close(chi2_p(6.634_897, 1.0), 0.01, 1e-6));
        assert!(close(chi2_p(30.577_914, 15.0), 0.01, 1e-6));
        assert!(close(chi2_p(0.0, 4.0), 1.0, 1e-12));
        // 2.576 standard deviations: two-sided 1%.
        let n = 10_000u64;
        let k = (n as f64 / 2.0 + 2.575_829 * 50.0).round() as u64;
        assert!(close(fair_coin_p(k, n), 0.01, 5e-4));
        assert!(close(fair_coin_p(5_000, n), 1.0, 1e-9));
    }
}
