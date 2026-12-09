import csv
import json
import tempfile
import unittest
import zipfile
from argparse import Namespace
from pathlib import Path

import train_model
from prepare_phiusiil import convert_dataset


class FeatureExtractionTests(unittest.TestCase):
    def test_decoy_brand_host_flags_expected_rules(self):
        features, href, domain = train_model.extract_features(
            "http://paypal-security-check.example-login.com/verify"
        )

        self.assertEqual(domain, "example-login.com")
        self.assertEqual(features["https"], 1)
        self.assertEqual(features["brand"], 1)
        self.assertEqual(features["urgency"], 1)
        self.assertEqual(features["hyphens"], 1)
        self.assertTrue(href.startswith("http://"))

    def test_official_https_domain_does_not_trigger_brand_rule(self):
        features, _, domain = train_model.extract_features(
            "https://accounts.google.com/signin"
        )

        self.assertEqual(domain, "google.com")
        self.assertEqual(features["https"], 0)
        self.assertEqual(features["brand"], 0)

    def test_grouping_recognizes_common_compound_suffix(self):
        self.assertEqual(train_model.registered_domain("secure.accounts.example.co.uk"), "example.co.uk")

    def test_invalid_scheme_is_rejected(self):
        with self.assertRaises(ValueError):
            train_model.extract_features("ftp://example.com/file")


class TrainingIntegrationTests(unittest.TestCase):
    def test_training_exports_model_and_same_split_ablation_report(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            input_path = temporary_path / "urls.csv"
            model_path = temporary_path / "model.json"
            report_path = temporary_path / "evaluation.json"

            with input_path.open("w", newline="", encoding="utf-8") as file:
                writer = csv.writer(file)
                writer.writerow(("url", "label"))
                for index in range(20):
                    writer.writerow((f"https://legitimate{index}.com/account", "legitimate"))
                    writer.writerow((f"http://paypal-security-{index}.net/verify", "phishing"))

            train_model.train(Namespace(
                input=input_path,
                model_output=model_path,
                evaluation_output=report_path,
                threshold=0.5,
                dataset_name="Synthetic test fixture",
                dataset_source="test-only",
                dataset_license="test-only",
                dataset_citation="not applicable",
                dataset_notes="fixture",
            ))

            model = json.loads(model_path.read_text(encoding="utf-8"))
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(model["status"], "trained")
            self.assertEqual(model["feature_ids"], list(train_model.FEATURE_IDS))
            self.assertEqual(set(model["weights"]), set(train_model.FEATURE_IDS))
            self.assertEqual(set(model["risk_priorities"]), set(train_model.FEATURE_IDS))
            self.assertTrue(set(model["risk_priorities"].values()).issubset(
                {"critical", "high", "moderate", "low"}
            ))
            self.assertEqual(report["dataset"]["notes"], "fixture")
            self.assertEqual(set(report["ablations_retrained_without_one_feature"]), set(train_model.FEATURE_IDS))
            self.assertIn(
                "delta_from_full_model",
                report["ablations_retrained_without_one_feature"]["brand"],
            )
            self.assertGreater(report["split"]["held_out_domains"], 0)


class PhiusiilPreparationTests(unittest.TestCase):
    def test_converter_inverts_uci_labels_and_writes_only_url_and_label(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            archive_path = temporary_path / "source.zip"
            output_path = temporary_path / "labeled_urls.csv"
            dataset = (
                "\ufeffFILENAME,URL,label\n"
                "one,https://legitimate-one.example,1\n"
                "two,http://phishing-two.example/verify,0\n"
                "three,https://legitimate-one.example:443/,0\n"
                "four,https://legitimate-other.example,1\n"
            )
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr(
                    "nested/PhiUSIIL_Phishing_URL_Dataset.csv",
                    dataset,
                )

            phishing_count, legitimate_count, conflicts, duplicates = convert_dataset(
                archive_path,
                output_path,
            )

            with output_path.open(encoding="utf-8", newline="") as output_file:
                rows = list(csv.DictReader(output_file))
            self.assertEqual((phishing_count, legitimate_count), (1, 1))
            self.assertEqual((conflicts, duplicates), (1, 0))
            self.assertEqual(
                {row["url"]: row["label"] for row in rows},
                {
                    "https://legitimate-other.example": "0",
                    "http://phishing-two.example/verify": "1",
                },
            )


if __name__ == "__main__":
    unittest.main()
