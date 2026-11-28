MailTrace Phase 3 — URL Classification Experimental Design Plan (Revised)
Milestone: Phase 3 — Machine Learning Model Training, Calibration & Evaluation
Status: REVISED PROPOSED EXPERIMENTAL DESIGN (Read-Only Documentation Revision)
Git Checkpoints: Phase 1 (`fb121e7`), Phase 2 (`d7d0827`)
Target Branch: `fix/campaign-datetime-timezone`
Dataset Base: 154,872 URLs (98,641 Legitimate, 56,231 Phishing), 102,248 Registered Domains
Dataset SHA-256 Checksum: `7c03897478afb6b86f645611cd58aacdeb894f8e87a18c0e4d31d41a12e47a2e`
---
1. Goal Description
Phase 3 transitions MailTrace from feature engineering (Phase 1) and dataset auditing/splitting (Phase 2) to empirical model development, probability calibration, threshold selection, and generalization evaluation.
The primary operational goal of MailTrace ML is to provide an offline, fast, advisory risk score ($P(\text{phishing} \mid \text{URL})$) for ingested email URLs without relying on live network lookups, external DNS, third-party APIs, or DOM rendering.
> [!IMPORTANT]
> **Advisory-Only Architecture Mandate:**
> In MailTrace, ML predictions are strictly advisory risk indicators for automated alert triage and security analyst investigation. ML predictions **cannot independently block URLs, exonerate suspicious findings, or override deterministic verdict policy** (e.g., confirmed PhishTank blocklist matches `PT-001`).
This design establishes a mathematically rigorous, reproducible, and leakage-immune experimental protocol to train and evaluate:
Logistic Regression (LR) — Convex linear baseline with interpretable coefficients.
Random Forest (RF) — Non-linear ensemble model capturing complex lexical feature interactions.
```mermaid
flowchart TD
    subgraph DataSplits ["Phase 2 Immutable Splits"]
        A_Train["Exp A Train (82,529 rows)<br>13,483 Phish / 69,046 Legit"]
        B_Train["Exp B Train (117,413 rows)<br>48,367 Phish / 69,046 Legit"]
        Val["Validation Partition (16,293 rows)<br>1,499 Phish / 14,794 Legit (9.20% Phish)"]
        CommonTest["Common Baseline Test (16,409 rows)<br>1,608 Phish / 14,801 Legit (9.80% Phish)"]
        DBoxTest["Dropbox PT Stress Slice (522 rows)<br>522 Phish / 0 Legit"]
        PTEval["PhishTank Holdout pt_eval (4,235 rows)<br>4,235 Phish / 0 Legit (100% Phish)"]
    end

    subgraph ValSubsets ["Proposed Validation Allocation (Domain-Isolated; Counts Are Estimates)"]
        ValCalib["val_calibration (~8,146 rows)<br>~750 Phish / ~7,396 Legit (9.20% Phish)<br>Fit Platt / Isotonic Calibrators"]
        ValThresh["val_threshold (~8,147 rows)<br>~749 Phish / ~7,398 Legit (9.20% Phish)<br>Select Thresholds & Ablation Evidence"]
    end

    subgraph TrainingPipeline ["Model Training & Tuning (Train-Only)"]
        CVTuning["3-Fold StratifiedGroupKFold<br>(groups = registered_domain)<br>Primary Metric: Average Precision (AP)"]
        LR["Logistic Regression<br>(StandardScaler on Train, C grid)"]
        RF["Random Forest<br>(20-30 Randomized Configurations)"]
    end

    subgraph CalibPhase ["Probability Calibration (Operational Prevalence)"]
        PlattPrimary["Platt / Sigmoid Scaling (Primary)"]
        IsotonicComp["Isotonic Regression (Comparison)"]
    end

    subgraph ThresholdingPhase ["Validation-Only Decision Threshold Selection"]
        TauF05["Primary: Max F0.5 (Precision-Oriented)"]
        TauF1["Balanced: Max F1"]
        TauAlert["High-Precision Alert (Precision >= 0.99)"]
        TauRecall["High-Sensitivity Queue (Recall >= 0.90)"]
    end

    subgraph EvaluationPhase ["Strict Holdout Evaluation (Locked Parameters)"]
        EvalCommon["Primary Benchmark:<br>Common 16,409 Test Records<br>(LR vs RF, Exp A vs Exp B, Full vs Ablated)"]
        EvalDBox["Mixed-Tenant Stress Slice:<br>522 Dropbox PhishTank Records"]
        EvalPT["Phishing-Only Holdout pt_eval:<br>4,235 Records (Recall & FNR ONLY)"]
    end

    Val --> ValSubsets
    A_Train & B_Train --> TrainingPipeline
    TrainingPipeline --> CalibPhase
    ValCalib --> CalibPhase
    CalibPhase --> ThresholdingPhase
    ValThresh --> ThresholdingPhase
    ThresholdingPhase --> EvaluationPhase
    CommonTest & DBoxTest & PTEval --> EvaluationPhase
```
---
2. User Review Decisions Incorporated
Domain-Grouped Cross-Validation: Standard `cv=5` is replaced by 3-fold `StratifiedGroupKFold` using `registered_domain` as grouping keys for hyperparameter tuning. This prevents intra-domain leakage during CV.
Prevalence-Aware Calibration Partitioning: Experiment B training contains 41.19% phishing, while the existing validation and common test partitions contain 9.20% and 9.80%, respectively. These differences indicate a sampling/prevalence shift; training-set probabilities should not be assumed to represent the deployment prior. The existing 16,293-row validation partition is therefore planned to be divided into two domain-isolated subsets: `val_calibration` for fitting the preselected calibration methods and `val_threshold` for threshold selection and validation-only ablation assessment. This assumes the validation prevalence is a reasonable proxy for deployment prevalence; that assumption must be documented and revisited if the deployment base rate differs. All test partitions remain unchanged.
Random Forest Search Space Reduction: Replaced combinatorial RF grid with 25 randomized configurations via `RandomizedSearchCV` to control compute footprint.
Calibration Hierarchy: Platt Scaling (Sigmoid) is designated as the primary calibration method, with Isotonic Regression evaluated alongside as a non-parametric comparison.
Corrected $F_{0.5}$ Mathematical Formulation: $F_{0.5}$ is a precision-oriented F-score. A beta value below 1 places greater emphasis on precision than recall; beta is not a literal linear weighting ratio. Report $F_{0.5}$ alongside precision, recall, and $F_1$.
Advisory High-Precision Alert Threshold: Renamed "Autonomous Block Threshold" to High-Precision Alert Threshold ($\tau_{\text{alert99}}$), explicitly stating that ML scores cannot independently block URLs.
Validation-Only Feature Selection & Ablation: All feature selection decisions—including whether to retain or deprecate `is_https`—are made strictly on validation evidence (`val_threshold` and training CV). Test data is touched only for final unbiased reporting.
Common Baseline Test & Stress Slice: The 16,409 common baseline records serve as the primary benchmark. The 522 Dropbox PhishTank records are reported separately as an isolated mixed-tenant stress-test slice.
Official ISCX-URL2016 Category Counts: Updated dataset counts to the official UNB documentation (Benign: >35,300, Defacement: >45,450, Phishing: ~10,000, Malware: >11,500, Spam: ~12,000). License terms will be verified upon access; dataset ingestion is scheduled for Phase 4.
Phase 2 Split Preservation: Exact row counts, domain counts, and hashes are strictly preserved.
---
3. Experimental Methodology
3.1 Immutable Split Accounting
Phase 3 operates directly on the immutable CSV splits generated in Phase 2 under random seed `42` (`ml/data/splits/`):
Partition	Total Records	Registered Domains	Legitimate (0)	Phishing (1)	Phishing Ratio	Role in Phase 3
Exp A Train	82,529	62,972	69,046	13,483	16.34%	Baseline training & 3-fold `StratifiedGroupKFold`
Exp B Train	117,413	71,076	69,046	48,367	41.19%	Augmented training & 3-fold `StratifiedGroupKFold`
Validation (`val`)	16,293	13,881	14,794	1,499	9.20%	Split into `val_calibration` and `val_threshold`
Common Baseline Test	16,409	13,817	14,801	1,608	9.80%	Primary benchmark holdout across all models
Exp B Test (Augmented)	16,931	13,817	14,801	2,130	12.58%	Common Test (16,409) + Dropbox PT Slice (522)
PT Eval (`pt_eval`)	4,235	3,474	0	4,235	100.00%	Phishing-only holdout (Recall & FNR only)
3.2 Addressing Class Prevalence & Validation Partition Allocation
The Prevalence Mismatch Problem
Experiment A training contains 16.34% phishing, while Experiment B contains 41.19% phishing because of the PhishTank-only training augmentation.
The existing validation partition contains 9.20% phishing and the common baseline test contains 9.80% phishing. These are observed dataset proportions, not a guarantee of the eventual production base rate.
A model trained on a sample with a different class prevalence may produce scores that are not calibrated to the target deployment population. Calibration on `val_calibration` is intended to adapt the score-to-probability mapping to the validation population, assuming it is a reasonable proxy for deployment. It does not prove calibration under future prevalence or distribution shift.
Domain-Separated Validation Subsets
To keep calibration fitting separate from threshold selection without altering any test holdout, the existing 16,293-row validation partition (`ml/data/splits/experiment_a_val.csv`) is planned to be partitioned into two domain-isolated subsets using a deterministic group-aware stratification procedure. The approximately 50/50 row allocation below is a planning target, not a verified split result. Use `registered_domain` as the indivisible group and random seed `42`.
`val_calibration` (~8,146 records, ~6,940 domains):
Phishing: ~750 | Legitimate: ~7,396 | Phishing Ratio: ~9.20%
Role: Strictly used to fit probability calibrators (Platt scaling and Isotonic regression) on a distribution intended to approximate operational base rates. This is a proxy, not proof of the production prevalence; if deployment prevalence differs, the calibrated probabilities may require later monitoring and recalibration.
`val_threshold` (~8,147 records, ~6,941 domains):
Phishing: ~749 | Legitimate: ~7,398 | Phishing Ratio: ~9.20%
Role: Strictly used to compute calibrated probabilities, select decision thresholds ($\tau^*$), and evaluate HTTPS ablation evidence.
Domain Isolation Requirements:
$$\text{Domains}(\text{val_calibration}) \cap \text{Domains}(\text{val_threshold}) = \emptyset$$
$$\text{Domains}(\text{val_calibration} \cup \text{val_threshold}) \cap \text{Domains}(\text{Exp A/B train}) = \emptyset$$
$$\text{Domains}(\text{val_calibration} \cup \text{val_threshold}) \cap \text{Domains}(\text{all test partitions and pt_eval}) = \emptyset$$
Validation Partition Verification: After generating the two subsets, report actual row counts, unique registered-domain counts, phishing counts, legitimate counts, phishing prevalence, random seed, and domain-overlap counts. Stratified group splitting only approximates class balance when domain groups have different sizes or class compositions; do not split a registered domain across subsets to force an exact 50/50 row split or exact prevalence. Replace all planning estimates with the actual generated counts in the implementation report.
Artifact Preservation: Store Phase 3-derived subset manifests and a verification report separately (for example, under `ml/data/splits/phase3_validation/`). Do not overwrite or modify the original Phase 2 split files.
Test Integrity: The common baseline test split (16,409 rows), the 522-row Dropbox stress slice, and `pt_eval` remain untouched.
3.3 Leakage Prevention Protocol
Fit Preprocessing on Train Only: Feature transformers (e.g. `StandardScaler` for Logistic Regression) are fit strictly on the training partition. Scalers apply previously computed training parameters ($\mu, \sigma$) to transform `val_calibration`, `val_threshold`, `test`, and `pt_eval`.
Deterministic Offline Extraction: All 32 features are extracted deterministically from raw URLs via Phase 1 `URLExtractor`. All 34 precomputed/asymmetric CSV columns remain permanently excluded.
No Test-Set Tuning: All hyperparameter tuning, calibration fitting, feature selection, model/feature-set selection, and threshold selection occur strictly before test evaluation. The primary calibrator is preselected as Platt/sigmoid; Isotonic is a prespecified comparison. Test data is used only for final frozen evaluation and is never used to select a model, feature set, calibrator, or threshold.
---
4. Model Configurations and Hyperparameters
4.1 Cross-Validation Strategy: StratifiedGroupKFold
Hyperparameter optimization inside training splits (`a_train` and `b_train`) uses 3-fold `StratifiedGroupKFold` with `groups = registered_domain`.
Standard random CV or stratified K-Fold allows subpaths of the same registered domain into different folds, leaking domain lexical patterns and inflating CV metrics.
Grouping by registered domain forces all URLs from a registered domain into either the training fold or the validation fold within each CV split.
Primary Optimization Metric: Average Precision (AP), computed consistently with scikit-learn's `average_precision_score`. In reports, label this metric `Average Precision (AP)` rather than using the ambiguous term `PR-AUC` unless a trapezoidal precision-recall area is separately computed and explicitly identified. Do not use accuracy as the primary selection metric under class imbalance.
4.2 Model Specifications
1. Logistic Regression (Linear Baseline)
Preprocessing: `StandardScaler` (fit on training fold only).
Solver: `lbfgs` (`max_iter=1000` initially). Check convergence warnings and coefficient stability; increase iterations or investigate scaling / optimization issues if convergence is not reached.
Loss: Binary cross-entropy with $L_2$ regularization.
Hyperparameter Grid (evaluated via 3-Fold StratifiedGroupKFold):
Inverse Regularization $C \in [0.001, 0.01, 0.1, 1.0, 10.0, 100.0]$
Class Weight: `[None, 'balanced']`
Total Configurations: 12 candidates
Random Seed: `42`
2. Random Forest (Non-Linear Ensemble)
Preprocessing: Raw feature vectors; tree-based split models generally do not require standardization because their split decisions are invariant to monotonic rescaling of individual features.
Search Strategy: `RandomizedSearchCV` evaluating 25 randomly sampled configurations from the parameter distributions, evaluated via 3-Fold `StratifiedGroupKFold` (`random_state=42`):
`n_estimators`: `[100, 200, 300]`
`max_depth`: `[15, 25, 35, None]`
`min_samples_split`: `[2, 5, 10]`
`min_samples_leaf`: `[1, 2, 4]`
`max_features`: `['sqrt', 'log2']`
`class_weight`: `[None, 'balanced', 'balanced_subsample']`
`n_jobs`: `-1` (parallel CPU execution)
---
5. Probability Calibration Strategy
5.1 Calibration Hierarchy & Methods
Primary Method: Platt Scaling / Sigmoid (`method='sigmoid'`):
Fits a parametric logistic regression mapping base model decision function scores to well-behaved posterior probabilities:
$$P(Y=1 \mid \hat{f}(x)) = \frac{1}{1 + \exp(A \cdot \hat{f}(x) + B)}$$
Highly robust against overfitting on moderate sample sizes; maintains monotonic probability gradients.
Comparison Method: Isotonic Regression (`method='isotonic'`):
Fits a non-parametric, piece-wise constant monotonic step function.
Evaluated alongside Platt scaling to determine whether non-linear distortion can be corrected without introducing step-function artifacts near critical decision thresholds.

5.2 Leakage-Safe Prevalence-Calibrated Workflow
Fit the Base Estimator: Train the selected Logistic Regression or Random Forest pipeline using only the relevant training partition (`a_train` or `b_train`). Hyperparameters must be selected using the prescribed training-only, 3-fold `StratifiedGroupKFold` procedure.
Freeze the Fitted Estimator: Do not refit the selected estimator on validation or calibration data. Keep all preprocessing and feature transformations fitted exclusively on training data.
Fit Platt Calibration (Primary): Use the fitted base estimator wrapped in `FrozenEstimator`. Fit the calibration layer using only the domain-separated `val_calibration` partition.
```python
   from sklearn.frozen import FrozenEstimator
   from sklearn.calibration import CalibratedClassifierCV

   calibrated_model = CalibratedClassifierCV(
       estimator=FrozenEstimator(fitted_base_estimator),
       method="sigmoid"
   )

   calibrated_model.fit(
       X_val_calibration,
       y_val_calibration
   )
   ```
Fit Isotonic Calibration (Comparison): Repeat the calibration procedure independently using `method="isotonic"`. Treat Platt scaling as the predetermined primary method; isotonic is a comparison, not a method selected by inspecting test results.
Calibration and Threshold Evaluation: Generate calibrated phishing probabilities on `val_threshold`. Report Brier score, Expected Calibration Error (ECE), and reliability diagrams. Select operating thresholds exclusively on `val_threshold`.
Test Evaluation: Freeze the selected estimator, calibration method and operating thresholds before evaluating the untouched test partitions. Never refit the calibrator or adjust thresholds using test data.
Important: The base estimator's training domains and `val_calibration` domains must be disjoint. `val_calibration` and `val_threshold` must have zero registered-domain overlap. Both validation subsets must also be disjoint from all training, common-test, Dropbox stress-slice, and `pt_eval` domains. Verify these properties from the generated manifests; do not rely only on the splitter configuration.
scikit-learn Compatibility: `FrozenEstimator` is available in scikit-learn 1.6 and later. Before implementation, verify that the installed version supports `sklearn.frozen.FrozenEstimator`, record and pin the exact scikit-learn version used, and do not fall back to the deprecated `cv='prefit'` interface. See the official CalibratedClassifierCV documentation.
6. Threshold Selection Strategy (Validation Data Only)
Decision thresholds ($\tau^*$) are selected exclusively on the `val_threshold` subset (~8,147 records, 9.20% phishing prevalence) using calibrated probabilities.
6.1 Threshold Objectives
Primary Threshold ($\tau_{F0.5}$ — Precision-Oriented):
The general $F_\beta$ metric is defined as:
$$F_\beta = (1 + \beta^2) \frac{\text{Precision} \cdot \text{Recall}}{\beta^2 \cdot \text{Precision} + \text{Recall}}$$
For $\beta = 0.5$:
$$F_{0.5} = \frac{(1 + 0.5^2) \cdot \text{Precision} \cdot \text{Recall}}{0.5^2 \cdot \text{Precision} + \text{Recall}} = \frac{1.25 \cdot \text{Precision} \cdot \text{Recall}}{0.25 \cdot \text{Precision} + \text{Recall}}$$

Mathematical Explanation: F0.5 is a precision-oriented F-score. A beta value below 1 places greater emphasis on precision than recall. Beta is not a literal linear weighting ratio. MailTrace reports F0.5 alongside precision, recall and F1.
Balanced Baseline Threshold ($\tau_{F1}$):
Maximizes the harmonic mean balancing precision and recall equally ($\beta = 1.0$):
$$F_1 = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$$
High-Precision Alert Threshold ($\tau_{\text{alert99}}$):
Finds the minimum probability threshold achieving at least 99% precision on validation data:
$$\tau_{\text{alert99}} = \min \left{ \tau \in [0, 1] \mid \text{Precision}(\tau) \ge 0.99 \right}$$
Designed for high-confidence automated alerting and prioritized analyst queues.
Advisory Reminder: This threshold cannot autonomously block URLs or override deterministic policy.
High-Sensitivity Queue Threshold ($\tau_{R90}$):
Finds the maximum probability threshold capturing at least 90% of phishing attacks on validation data:
$$\tau_{R90} = \max \left{ \tau \in [0, 1] \mid \text{Recall}(\tau) \ge 0.90 \right}$$
---
7. HTTPS Ablation Methodology & Validation-Only Decision Protocol
7.1 Empirical Threat & Temporal/Source Bias
The Phase 2 dataset audit revealed an acute crawl artifact:
Legitimate URLs (`Dataset.csv`): Older Australian institutional/educational crawl (`.edu.au`, `.gov.au`). HTTPS rate: 34.9%.
Phishing URLs (`verified_online.csv`): Active PhishTank attacks. HTTPS rate: 94.6%.
In modern 2026 web traffic, legitimate URLs are overwhelmingly HTTPS (>95%). An unconstrained model trained on this dataset risks using `is_https == 1` as a positive shortcut for phishing, resulting in unacceptable false positive rates on benign secure websites.
7.2 Validation-Only Decision Protocol
> [!CAUTION]
> **Strict Scientific Rule:** The decision to retain or permanently deprecate the `is_https` feature must be made **entirely on validation evidence** (`val_threshold` and training CV). Test-set results must never be inspected to influence feature selection.
Ablation Model Training:
Train baseline models using all 32 features.
Train ablated models using 31 features (excluding feature #25 `is_https`).
Validation Evidence Assessment (on `val_threshold`):
Feature Importance / Weight: Inspect Logistic Regression coefficient $\beta_{\text{is_https}}$ and Random Forest feature importance.
Delta Metrics on Validation:
$$\Delta \text{AP} = \text{AP}{\text{ablated}} - \text{AP}{\text{baseline}}$$
$$\Delta F_{0.5} = F_{0.5,\text{ablated}} - F_{0.5,\text{baseline}}$$
Benign HTTPS False Alarm Rate: Measure the false positive rate specifically on legitimate HTTPS URLs in `val_threshold`:
$$\text{FPR}{\text{HTTPS-benign}} = \frac{\text{FP}{\text{HTTPS}}}{\text{TN}{\text{HTTPS}} + \text{FP}{\text{HTTPS}}}$$
Deprecation Decision Gate:
If the baseline 32-feature model exhibits positive coefficient bias ($\beta_{\text{is_https}} > 0$) and causes an elevated $\text{FPR}_{\text{HTTPS-benign}}$ on `val_threshold`, the `is_https` feature will be officially deprecated prior to final test reporting.
---
8. Evaluation Tables and Reporting Format
Final evaluation executes strictly on frozen model pipelines and locked thresholds $\tau^*$.
Table 1: Primary Benchmark — Common Baseline Test (Exact 16,409 Records)
Evaluates side-by-side discrimination on identical 13,817 registered domains across all models and ablation variants.
Model Candidate	Features	Preprocessing / Weighting	Calibrator	Selected $\tau^*$ Metric	Precision	Recall	$F_1$	$F_{0.5}$	ROC-AUC	Average Precision (AP)	Brier Score	ECE	Latency (ms)
LR (Exp A)	32 Features	Scaled, Unweighted	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
LR (Exp A)	32 Features	Scaled, Balanced	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
LR (Exp A - Ablated)	31 Features	Scaled, Balanced	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
RF (Exp A)	32 Features	Raw, Unweighted	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
RF (Exp A)	32 Features	Raw, Balanced	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
RF (Exp A - Ablated)	31 Features	Raw, Balanced	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
LR (Exp B)	32 Features	Scaled, Balanced	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
LR (Exp B - Ablated)	31 Features	Scaled, Balanced	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
RF (Exp B)	32 Features	Raw, Balanced	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
RF (Exp B - Ablated)	31 Features	Raw, Balanced	Platt	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
RF (Exp B - Comparison)	32 Features	Raw, Balanced	Isotonic	Max $F_{0.5}$	-	-	-	-	-	-	-	-	-
Table 2: Augmented Experiment B Test Holdout (16,931 Records)
Evaluates Experiment B models on the common test holdout plus the 522 Dropbox PhishTank records.
Model Candidate	Features	Threshold $\tau^*$	TP	FP	TN	FN	Precision	Recall	$F_1$	$F_{0.5}$	Average Precision (AP)
LR (Exp B)	32 Features	Locked from Val	-	-	-	-	-	-	-	-	-
LR (Exp B - Ablated)	31 Features	Locked from Val	-	-	-	-	-	-	-	-	-
RF (Exp B)	32 Features	Locked from Val	-	-	-	-	-	-	-	-	-
RF (Exp B - Ablated)	31 Features	Locked from Val	-	-	-	-	-	-	-	-	-
Table 3: Mixed-Tenant Stress Slice — 522 Dropbox PhishTank Records
Evaluates discrimination specifically on the 522 PhishTank lure URLs sharing the registered domain `dropbox.com` with benign URLs.
Model Candidate	Features	Total Phish Rows	Detections (TP)	Misses (FN)	Recall (%)	False-Negative Rate (%)	Mean Probability
LR (Exp A)	32 Features	522	-	-	-	-	-
LR (Exp A - Ablated)	31 Features	522	-	-	-	-	-
RF (Exp A)	32 Features	522	-	-	-	-	-
RF (Exp A - Ablated)	31 Features	522	-	-	-	-	-
LR (Exp B)	32 Features	522	-	-	-	-	-
LR (Exp B - Ablated)	31 Features	522	-	-	-	-	-
RF (Exp B)	32 Features	522	-	-	-	-	-
RF (Exp B - Ablated)	31 Features	522	-	-	-	-	-
Table 4: Phishing-Only PhishTank Holdout (`pt_eval` — 4,235 Records)
Strictly reports Recall and False-Negative Rate only. Precision, Specificity, F1, and AUC metrics are mathematically undefined and explicitly omitted.
Model Candidate	Features	Total Attacks	Correct Detections (TP)	Missed Attacks (FN)	Recall (Detection Rate)	False Negative Rate (FNR)	Median Score
LR (Exp A)	32 Features	4,235	-	-	-	-	-
LR (Exp A - Ablated)	31 Features	4,235	-	-	-	-	-
RF (Exp A)	32 Features	4,235	-	-	-	-	-
RF (Exp A - Ablated)	31 Features	4,235	-	-	-	-	-
LR (Exp B)	32 Features	4,235	-	-	-	-	-
LR (Exp B - Ablated)	31 Features	4,235	-	-	-	-	-
RF (Exp B)	32 Features	4,235	-	-	-	-	-
RF (Exp B - Ablated)	31 Features	4,235	-	-	-	-	-
---
9. External Evaluation Plan: ISCX-URL2016 Specification
To prepare an independent external benchmark without claiming external generalization prematurely, we define the requirements for evaluating against ISCX-URL2016 (Canadian Institute for Cybersecurity, University of New Brunswick).
9.1 Official UNB Category Distribution
Per the official UNB CIC dataset documentation, ISCX-URL2016 reports five URL categories. The published category counts below are approximate / lower-bound descriptions; do not infer an exact total from these rounded figures. Verify the exact record count from the specific downloaded release:
Benign URLs: Over 35,300 URLs (crawled from Alexa top websites, verified via VirusTotal).
Defacement URLs: More than 45,450 URLs (trusted Alexa-ranked websites hosting hidden/defaced web pages).
Phishing URLs: Around 10,000 URLs (sourced from OpenPhish).
Malware URLs: More than 11,500 URLs (sourced from DNS-BH malware domain project).
Spam URLs: Around 12,000 URLs (sourced from WEBSPAM-UK2007).
Source: University of New Brunswick — CIC URL dataset (ISCX-URL2016). Published category counts are approximate / lower-bound descriptions; verify exact counts and terms for the downloaded release.
9.2 Ingestion & Evaluation Requirements (Phase 4 Scheduled)
Phasing: Ingestion and benchmarking are officially scheduled for Phase 4 (Evaluation, Generalization & Hardening). No datasets or external files will be added during Phase 3.
Licensing & Terms of Use: Licensing terms and restrictions will not be assumed and must be verified upon accessing the official UNB download portal.
Leakage & Domain Overlap Audit: Extract registered domains from all ISCX-URL2016 URLs using the Phase 1 offline Public Suffix List snapshot (`public_suffix_list.dat`). Compare the external domains against the union of all internal MailTrace domains: Experiment A and B training domains, the shared validation domains (including the derived `val_calibration` and `val_threshold` subsets), the common baseline test domains, the additional 522-row Dropbox stress slice, and `pt_eval` domains. Report total external URLs, unique external registered domains, URL- and domain-overlap counts and percentages, and the number / percentage of URLs whose registered domains are absent from every MailTrace partition. Only URLs whose registered domains do not occur in any MailTrace partition may be described as zero-shot domain evaluation. Report overlapping and zero-shot subsets separately where sample sizes permit.
Evaluation Scope: The primary external task is binary Benign vs Phishing. A secondary Benign vs All-Malicious task may aggregate Phishing, Malware, Spam, and Defacement only after the dataset's label semantics and mapping are verified. Report the two tasks separately; do not combine their labels or metrics.
Offline Feature Pipeline: All 32 features will be computed dynamically from raw URL strings using Phase 1 `URLExtractor`. All precomputed CSV features in ISCX will be dropped.
---
10. Risks, Limitations, and Unresolved Decisions
10.1 Technical & Operational Risks
Risk	Severity	Impact	Mitigation Strategy
Temporal Concept Drift	High	Historical datasets (e.g. 2016 crawls) do not capture modern evasive techniques (decentralized gateways, Cloudflare workers lures).	Acknowledge that offline lexical ML is strictly an advisory component; retain deterministic integration with PhishTank (`PT-001`).
HTTPS Shortcut Learning	High	Model learns that `is_https=1` implies phishing due to crawl source asymmetry.	Conduct validation-only ablation study; deprecate `is_https` if validation shows positive coefficient and elevated benign false alarm rate.
Prevalence / Distribution Shift	Medium	Training and validation class proportions differ, especially in Experiment B. Validation prevalence may also differ from real deployment prevalence.	Fit the preselected calibrator on `val_calibration`; document that this only approximates the deployment population and monitor calibration under distribution shift.
10.2 System Limitations
Offline Lexical Boundary: Operates exclusively on URL anatomy. Cannot inspect DNS records, WHOIS registration age, SSL certificates, or HTTP/DOM response bodies.
PSL Snapshot Dependency: Registered domain grouping depends on the version-pinned `2026-01-15` Public Suffix List snapshot.
10.3 Agreed Design Decisions and Remaining Implementation Checks
Validation Partition: Use a domain-isolated split targeting approximately 50/50 of validation rows, with `random_state=42`. This is a target only; implementation must report actual rows, domain counts, class counts, prevalence, and overlap checks. Do not compromise group isolation to force balance.
31-Feature Ablated Model: Treat the ablated model as a candidate, not an automatic production default. Its retention as a deployment candidate must be supported by validation evidence. Production adoption requires a separate integration and security review; never select it based on test results.
ISCX-URL2016 Scope: Use Benign vs Phishing as the primary external benchmark. A separately reported Benign vs All-Malicious experiment is secondary and conditional on verifying class definitions and label mapping.
scikit-learn Compatibility: Confirm `FrozenEstimator` availability, record and pin the exact library version, and verify the calibration API with a small isolated test before running the full experiment.
Resource Budget: Confirm available RAM and CPU before selecting Random Forest worker count. Record runtime and hardware context; avoid unbounded parallelism that can exhaust memory.
External Dataset Access: In Phase 4, verify the official download source, licensing / terms, exact release counts, raw-label mapping, and URL availability before ingestion.