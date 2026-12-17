"""Learning isolation and validation-only selection acceptance tests."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import numpy as np
from sklearn.dummy import DummyClassifier
from sklearn.tree import DecisionTreeClassifier

from backend.model_inputs import binary_target, validate_feature_names
from backend.tune_models import sample_data, select_model


class Stage4Tests(unittest.TestCase):
    def test_test_and_validation_sampling_do_not_change_training(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / 'audit.json'
            audit.write_text(json.dumps({'columns': [{'normalized_name': 'value', 'role': 'candidate_feature'}]}))
            for day in ('monday', 'tuesday', 'wednesday', 'thursday', 'friday'):
                rows = [{'flow_id': f'{day}-{i}', 'evaluation_label': 'BENIGN' if i % 2 else 'Attack', 'value': i} for i in range(300)]
                (root / f'{day}.jsonl').write_text('\n'.join(json.dumps(row) for row in rows))
            with redirect_stdout(io.StringIO()):
                first = sample_data(root, audit, train_per_class=12, validation_size=30, test_size=30)['arrays']
                second = sample_data(root, audit, train_per_class=12, validation_size=60, test_size=60)['arrays']
                (root / 'thursday.jsonl').write_text('\n'.join(json.dumps({'flow_id': f'changed-{i}', 'evaluation_label': 'BENIGN' if i % 2 else 'Attack', 'value': 10000+i}) for i in range(600)))
                third = sample_data(root, audit, train_per_class=12, validation_size=30, test_size=30)['arrays']
            for name in ('X_train', 'y_train'):
                np.testing.assert_array_equal(first[name], second[name])
                np.testing.assert_array_equal(first[name], third[name])
            for name in ('X_validation', 'y_validation'):
                np.testing.assert_array_equal(first[name], third[name])

    def test_selection_and_preprocessing_use_training_and_validation_only(self):
        train = np.array([[0.], [2.], [8.], [10.], [np.nan]])
        truth = np.array([0, 0, 1, 1, 0])
        validation = np.array([[-100.], [100.]])
        with redirect_stdout(io.StringIO()):
            name, pipeline, comparisons = select_model(train, truth, validation, np.array([0, 1]), candidates=[
                ('constant', False, DummyClassifier(strategy='most_frequent')),
                ('tree', True, DecisionTreeClassifier(max_depth=1, random_state=42)),
            ])
        self.assertEqual(name, 'tree')
        self.assertEqual(len(comparisons), 2)
        np.testing.assert_array_equal(pipeline.steps[0][1].statistics_, [5.])
        np.testing.assert_array_equal(pipeline.steps[1][1].mean_, [5.])
        np.testing.assert_array_equal(pipeline.predict(validation), [0, 1])

    def test_reference_fields_duplicates_and_invalid_truth_are_rejected(self):
        for names in ([], ['value', 'value'], ['src_port'], ['class'], ['target'], ['evaluation_label'], ['Label']):
            with self.assertRaises(ValueError):
                validate_feature_names(names)
        for label in (None, '', ' ', 1, ' BENIGN'):
            with self.assertRaises(ValueError):
                binary_target(label)
        self.assertEqual(binary_target('BENIGN'), 0)
        self.assertEqual(binary_target('NewAttack'), 1)


if __name__ == '__main__':
    unittest.main()
