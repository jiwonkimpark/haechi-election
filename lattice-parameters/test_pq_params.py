"""Regression tests for validation failures and the published size accounting.

Run with: python3 -m unittest -v test_pq_params
The synthetic cache fixture below is test data, not estimator evidence.
"""
import contextlib
import copy
import io
import json
import math
import os
import tempfile
import unittest

import pq_params as params


def synthetic_cache():
    cache = {'metadata': {'estimator_commit': params.ESTIMATOR_COMMIT,
                          'sage_version': 'test-fixture',
                          'python_version': 'test-fixture',
                          'N': params.N, 'beta': params.BETA,
                          'rough_cost_model': 'ADPS16',
                          'default_cost_model': 'MATZOV',
                          'default_lwe_exclusions': ['arora-gb', 'bkw']}}
    for n, config in params.TABLE.items():
        P = params.derive(n, config['nu'], config['k'], config['kap'], config['qbits'])
        Q = params.with_agg(P, config['D'])
        record = {field: Q[field] for field in ('n', 'q', 'k', 'nu', 'kap', 'D', 'sigma', 'sigma_D')}
        record['log2q'] = math.log2(Q['q'])
        for family in ('MSIS-binding', 'MSIS-aggregated', 'MLWE-hiding'):
            rough_names = ['lattice'] if family.startswith('MSIS') else ['usvp', 'dual_hybrid']
            full_names = ['lattice'] if family.startswith('MSIS') else [
                'usvp', 'bdd', 'bdd_hybrid', 'bdd_mitm_hybrid', 'dual', 'dual_hybrid']
            rough = {name: 200.0 + i for i, name in enumerate(rough_names)}
            full = {name: 230.0 + i for i, name in enumerate(full_names)}
            record[family] = dict(rough=200.0, rough_via=rough_names[0], rough_all=rough,
                                  full=230.0, full_via=full_names[0], all=full)
        cache[str(n)] = record
    return cache


class CacheValidationTests(unittest.TestCase):
    def test_complete_consistent_cache_is_accepted(self):
        cache = synthetic_cache()
        self.assertIs(params.validate_estimator_cache(cache), cache)

    def test_missing_or_malformed_cache_fails_before_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'cache.json')
            for contents in (None, '{not JSON'):
                if contents is not None:
                    with open(path, 'w', encoding='utf-8') as handle:
                        handle.write(contents)
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(params.main(path), 1)
                self.assertIn('ERROR:', stderr.getvalue())
                self.assertEqual(params.CHECKS, [])

    def test_missing_provenance_or_wrong_pin_is_rejected(self):
        for field in ('estimator_commit', 'sage_version', 'python_version'):
            cache = synthetic_cache()
            del cache['metadata'][field]
            with self.subTest(field=field), self.assertRaises(params.CacheError):
                params.validate_estimator_cache(cache)
        cache = synthetic_cache()
        cache['metadata']['estimator_commit'] = '0' * 40
        with self.assertRaises(params.CacheError):
            params.validate_estimator_cache(cache)

    def test_exact_modulus_and_all_parameters_are_validated(self):
        for field in ('n', 'q', 'k', 'nu', 'kap', 'D', 'log2q', 'sigma', 'sigma_D'):
            cache = synthetic_cache()
            cache['100'][field] += 1
            with self.subTest(field=field), self.assertRaises(params.CacheError):
                params.validate_estimator_cache(cache)
        for field, value in (('N', 512), ('beta', 2), ('rough_cost_model', 'other'),
                             ('default_cost_model', 'other'), ('default_lwe_exclusions', [])):
            cache = synthetic_cache()
            cache['metadata'][field] = value
            with self.subTest(metadata=field), self.assertRaises(params.CacheError):
                params.validate_estimator_cache(cache)

    def test_missing_record_family_or_attack_is_rejected(self):
        mutations = [lambda c: c.pop('50'),
                     lambda c: c['50'].pop('MSIS-binding'),
                     lambda c: c['50']['MLWE-hiding']['rough_all'].pop('dual_hybrid'),
                     lambda c: c['50']['MLWE-hiding']['all'].pop('bdd')]
        for mutate in mutations:
            cache = synthetic_cache()
            mutate(cache)
            with self.assertRaises(params.CacheError):
                params.validate_estimator_cache(cache)

    def test_nonfinite_costs_and_inconsistent_minima_are_rejected(self):
        for value in (float('inf'), float('nan'), -1, True):
            cache = synthetic_cache()
            cache['10']['MSIS-binding']['rough_all']['lattice'] = value
            with self.subTest(value=value), self.assertRaises(params.CacheError):
                params.validate_estimator_cache(cache)
        for mode in ('rough', 'full'):
            cache = synthetic_cache()
            cache['10']['MLWE-hiding'][mode] += 1
            with self.subTest(mode=mode), self.assertRaises(params.CacheError):
                params.validate_estimator_cache(cache)
        cache = synthetic_cache()
        cache['10']['MLWE-hiding']['rough_via'] = 'dual_hybrid'
        with self.assertRaises(params.CacheError):
            params.validate_estimator_cache(cache)


class ParameterAccountingTests(unittest.TestCase):
    @staticmethod
    def parameters(n):
        config = params.TABLE[n]
        return params.with_agg(params.derive(n, config['nu'], config['k'], config['kap'],
                                           config['qbits']), config['D'])

    def test_published_sizes_and_arities_are_unchanged(self):
        expected = {10: (64320, 24392, 100241.350976),
                    50: (214272, 17244, 317098.975392),
                    100: (408160, 14928, 597619.227904)}
        for n, (ballot, nodes, total) in expected.items():
            with self.subTest(n=n):
                Q = self.parameters(n)
                sizes = params.sizes(Q)
                self.assertEqual(sizes['ballot_B'], ballot)
                self.assertEqual(sizes['nodes'], nodes)
                self.assertAlmostEqual(sizes['total_pb_B'], total, places=6)
                self.assertEqual(params.arity_ceiling(Q), Q['D'])

    def test_infeasible_initial_arity_and_unary_tree_are_rejected(self):
        P = params.derive(100, 7, 216, 41, 34)
        self.assertEqual(params.arity_ceiling(P), 0)
        with self.assertRaises(ValueError):
            params.tree_shape(100, 1)

    def test_minimum_width_requires_a_strictly_larger_admissible_prime(self):
        self.assertEqual(params.min_modulus_width(4), 3)
        self.assertEqual(params.min_modulus_width(5), 4)
        self.assertEqual(params.min_modulus_width(13), 5)
        for n in params.TABLE:
            Q = self.parameters(n)
            self.assertEqual(params.min_modulus_width(Q['B_bind']), params.MODULUS_ONLY_WIDTHS[n])
            self.assertEqual(params.min_modulus_width(Q['B_agg']), Q['bq'])

    def test_modulus_only_comparison_keeps_ranks_and_widths_fixed(self):
        expected = {10: (61824, 2496), 50: (206528, 7744), 100: (386944, 21216)}
        for n, (hypothetical, delta) in expected.items():
            with self.subTest(n=n):
                Q = self.parameters(n)
                original = copy.deepcopy(Q)
                actual = params.modulus_only_ballot_bytes(Q, params.MODULUS_ONLY_WIDTHS[n])
                self.assertEqual(actual, hypothetical)
                self.assertEqual(params.modulus_only_ballot_bytes(Q, Q['bq']) - actual, delta)
                self.assertEqual(Q, original)

    def test_conditioning_at_maximum_arity(self):
        Q = self.parameters(100)
        cap, norm, loss = params.conditioning_bounds(Q)
        self.assertAlmostEqual(cap, 0.117987733311, places=10)
        self.assertLess(norm, 1e-85)
        self.assertLess(loss, 0.5)
        with self.assertRaises(ValueError):
            params.simulation_error_terms(dict(Q, D=5 * Q['D']))

    def test_simulation_error_counts_ballot_and_node_proofs(self):
        for n in params.TABLE:
            with self.subTest(n=n):
                Q = self.parameters(n)
                nv = Q['D'] + 1  # Two first-level nodes and one root.
                sampling, tails = params.simulation_error_terms(Q, nv)
                self.assertEqual(sampling, (nv + 3) * 2.0 ** -98)
                ballot_tail = 2 * Q['k'] * 2.0 ** (-1.16 * params.N)
                node_tail = (Q['D'] + 1) * ballot_tail
                self.assertTrue(math.isclose(tails, nv * ballot_tail + 3 * node_tail))


if __name__ == '__main__':
    unittest.main()
