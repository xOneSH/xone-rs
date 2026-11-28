// Port of Go's sort.Slice via XinFinOrg/XDPoSChain common/sort/slice.go.
// Copyright 2017 The Go Authors. BSD-3-Clause; the full notice is in /NOTICE.
//! geth-XDC `common/sort.Slice` (`common/sort/slice.go:29-190`): the frozen, unstable quicksort
//! that picks the masternodes among equal stakes. The order of equal elements depends on its exact
//! sequence of comparisons and swaps, so it is ported step by step and not replaced by
//! `sort_by`.

struct Data<'a, T, F> {
    v: &'a mut [T],
    less: F,
}

impl<T, F: Fn(&T, &T) -> bool> Data<'_, T, F> {
    fn less(&self, i: usize, j: usize) -> bool {
        (self.less)(&self.v[i], &self.v[j])
    }
    fn swap(&mut self, i: usize, j: usize) {
        self.v.swap(i, j);
    }
}

/// `sort.Slice(x, less)` with geth's frozen algorithm. `less` is called as `less(&x[i], &x[j])`.
pub(crate) fn sort_slice<T, F: Fn(&T, &T) -> bool>(v: &mut [T], less: F) {
    let n = v.len();
    let mut depth = 0usize;
    let mut i = n;
    while i > 0 {
        depth += 1;
        i >>= 1;
    }
    let mut d = Data { v, less };
    quick_sort(&mut d, 0, n, depth * 2);
}

fn quick_sort<T, F: Fn(&T, &T) -> bool>(
    d: &mut Data<'_, T, F>,
    mut a: usize,
    mut b: usize,
    mut max_depth: usize,
) {
    while b - a > 12 {
        if max_depth == 0 {
            heap_sort(d, a, b);
            return;
        }
        max_depth -= 1;
        let (mlo, mhi) = do_pivot(d, a, b);
        if mlo - a < b - mhi {
            quick_sort(d, a, mlo, max_depth);
            a = mhi;
        } else {
            quick_sort(d, mhi, b, max_depth);
            b = mlo;
        }
    }
    if b - a > 1 {
        for i in a + 6..b {
            if d.less(i, i - 6) {
                d.swap(i, i - 6);
            }
        }
        insertion_sort(d, a, b);
    }
}

fn heap_sort<T, F: Fn(&T, &T) -> bool>(d: &mut Data<'_, T, F>, a: usize, b: usize) {
    let (first, hi) = (a, b - a);
    for i in (0..=(hi - 1) / 2).rev() {
        sift_down(d, i, hi, first);
    }
    for i in (0..hi).rev() {
        d.swap(first, first + i);
        sift_down(d, 0, i, first);
    }
}

fn do_pivot<T, F: Fn(&T, &T) -> bool>(
    d: &mut Data<'_, T, F>,
    lo: usize,
    hi: usize,
) -> (usize, usize) {
    let m = (lo + hi) >> 1;
    if hi - lo > 40 {
        let s = (hi - lo) / 8;
        median_of_three(d, lo, lo + s, lo + 2 * s);
        median_of_three(d, m, m - s, m + s);
        median_of_three(d, hi - 1, hi - 1 - s, hi - 1 - 2 * s);
    }
    median_of_three(d, lo, m, hi - 1);
    let pivot = lo;
    let (mut a, mut c) = (lo + 1, hi - 1);
    while a < c && d.less(a, pivot) {
        a += 1;
    }
    let mut b = a;
    loop {
        while b < c && !d.less(pivot, b) {
            b += 1;
        }
        while b < c && d.less(pivot, c - 1) {
            c -= 1;
        }
        if b >= c {
            break;
        }
        d.swap(b, c - 1);
        b += 1;
        c -= 1;
    }
    let mut protect = hi - c < 5;
    if !protect && hi - c < (hi - lo) / 4 {
        let mut dups = 0;
        if !d.less(pivot, hi - 1) {
            d.swap(c, hi - 1);
            c += 1;
            dups += 1;
        }
        if !d.less(b - 1, pivot) {
            b -= 1;
            dups += 1;
        }
        if !d.less(m, pivot) {
            d.swap(m, b - 1);
            b -= 1;
            dups += 1;
        }
        protect = dups > 1;
    }
    if protect {
        loop {
            while a < b && !d.less(b - 1, pivot) {
                b -= 1;
            }
            while a < b && d.less(a, pivot) {
                a += 1;
            }
            if a >= b {
                break;
            }
            d.swap(a, b - 1);
            a += 1;
            b -= 1;
        }
    }
    d.swap(pivot, b - 1);
    (b - 1, c)
}

fn insertion_sort<T, F: Fn(&T, &T) -> bool>(d: &mut Data<'_, T, F>, a: usize, b: usize) {
    for i in a + 1..b {
        let mut j = i;
        while j > a && d.less(j, j - 1) {
            d.swap(j, j - 1);
            j -= 1;
        }
    }
}

fn sift_down<T, F: Fn(&T, &T) -> bool>(d: &mut Data<'_, T, F>, lo: usize, hi: usize, first: usize) {
    let mut root = lo;
    loop {
        let mut child = 2 * root + 1;
        if child >= hi {
            return;
        }
        if child + 1 < hi && d.less(first + child, first + child + 1) {
            child += 1;
        }
        if !d.less(first + root, first + child) {
            return;
        }
        d.swap(first + root, first + child);
        root = child;
    }
}

fn median_of_three<T, F: Fn(&T, &T) -> bool>(
    d: &mut Data<'_, T, F>,
    m1: usize,
    m0: usize,
    m2: usize,
) {
    if d.less(m1, m0) {
        d.swap(m1, m0);
    }
    if d.less(m2, m1) {
        d.swap(m2, m1);
        if d.less(m1, m0) {
            d.swap(m1, m0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Golden = ((u32, u32, u32), &'static [u32]);

    fn scrambled(n: usize) -> Vec<u32> {
        (0..u32::try_from(n).expect("test size fits u32"))
            .map(|i| i.wrapping_mul(2_654_435_761) % 1009)
            .collect()
    }

    #[test]
    fn heap_sort_path_sorts_the_range_it_is_given() {
        for n in [13usize, 14, 15, 30, 31, 100] {
            let mut v = scrambled(n);
            let mut want = v.clone();
            want.sort_unstable();
            let mut d = Data {
                v: &mut v,
                less: |a: &u32, b: &u32| a < b,
            };
            // depth 0 sends the first pass of quick_sort straight to heap_sort
            quick_sort(&mut d, 0, n, 0);
            assert_eq!(v, want, "n = {n}");
        }
    }

    #[test]
    fn heap_sort_leaves_the_outside_of_the_range_alone() {
        let mut v = scrambled(40);
        let (head, tail) = (v[..5].to_vec(), v[35..].to_vec());
        let mut d = Data {
            v: &mut v,
            less: |a: &u32, b: &u32| a < b,
        };
        heap_sort(&mut d, 5, 35);
        assert_eq!(v[..5], head[..]);
        assert_eq!(v[35..], tail[..]);
        assert!(v[5..35].windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn sort_slice_sorts_every_size() {
        for n in 0..300usize {
            let mut v = scrambled(n);
            let mut want = v.clone();
            want.sort_unstable();
            sort_slice(&mut v, |a, b| a < b);
            assert_eq!(v, want, "n = {n}");
            // the geth call sites use a non-strict `>=`: the keys must still come out descending
            let mut w = scrambled(n);
            sort_slice(&mut w, |a, b| a >= b);
            assert!(w.windows(2).all(|p| p[0] >= p[1]), "n = {n}");
        }
    }

    #[test]
    fn sort_slice_is_a_permutation_with_many_ties() {
        let mut v: Vec<(u32, u32)> = (0..500).map(|i| (i * 7 % 5, i)).collect();
        sort_slice(&mut v, |a, b| a.0 >= b.0);
        assert!(v.windows(2).all(|p| p[0].0 >= p[1].0));
        let mut ids: Vec<u32> = v.iter().map(|p| p.1).collect();
        ids.sort_unstable();
        assert!(ids.iter().copied().eq(0..500));
    }

    /// Same shape with a strict `less = a.key > b.key`. With `>=` the duplicate-protection branch
    /// of `doPivot` never changes the result, so only a strict comparator pins it to geth. Golden
    /// ids from geth-XDC `common/sort.Slice` (go 1.22, same generator).
    #[test]
    fn tie_order_matches_geth_sort_slice_strict_less() {
        #[rustfmt::skip]
        let golden: &[Golden] = &[
            ((41, 9, 1), &[35, 17, 26, 8, 7, 34, 16, 25, 6, 15, 24, 33, 5, 23, 14, 32, 31, 13, 4, 22, 40, 21, 3, 39, 12, 30, 20, 11, 38, 2, 29, 28, 37, 19, 1, 10, 36, 9, 27, 18, 0]),
            ((64, 5, 7), &[47, 52, 2, 22, 57, 62, 12, 7, 42, 32, 17, 37, 27, 34, 14, 59, 24, 39, 9, 19, 4, 29, 44, 54, 49, 11, 26, 51, 46, 21, 1, 31, 16, 41, 61, 6, 56, 36, 48, 38, 13, 53, 33, 43, 3, 18, 28, 23, 58, 8, 63, 55, 45, 40, 35, 30, 25, 20, 0, 15, 60, 10, 5, 50]),
        ];
        for ((n, m, mul), want) in golden {
            let mut v: Vec<(u32, u32)> = (0..*n).map(|i| ((i * mul) % m, i)).collect();
            sort_slice(&mut v, |a, b| a.0 > b.0);
            let got: Vec<u32> = v.iter().map(|p| p.1).collect();
            assert_eq!(&got, want, "n = {n}, m = {m}, mul = {mul}");
        }
    }

    /// #2439: the order geth-XDC's own `common/sort.Slice` leaves on keyed inputs with many ties
    /// (`conformance/vectors/gosort`, written by `gen/main.go` from a geth-XDC checkout).
    #[test]
    fn equals_geth_sort_slice_on_ties() {
        #[derive(serde::Deserialize)]
        struct Case {
            keys: Vec<i64>,
            order: Vec<usize>,
        }
        let path = format!(
            "{}/../../conformance/vectors/gosort/vectors.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw = std::fs::read_to_string(path).expect("gosort vectors");
        let cases: Vec<Case> = serde_json::from_str(&raw).expect("gosort vectors json");
        assert!(cases.len() > 190, "{} cases", cases.len());
        for (i, c) in cases.iter().enumerate() {
            let mut idx: Vec<usize> = (0..c.keys.len()).collect();
            sort_slice(&mut idx, |a, b| c.keys[*a] < c.keys[*b]);
            assert_eq!(idx, c.order, "case {i} (n = {})", c.keys.len());
        }
    }
}
