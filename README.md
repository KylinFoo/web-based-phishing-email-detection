# Web-Based Phishing Email Detection System

## 1. About the Project

The Web-Based Phishing Email Detection System is a Python Flask web application developed to help non-technical users identify potentially suspicious emails through a rule-based heuristic approach.

Users can paste raw email content or upload `.eml` files for analysis. The system evaluates ten predefined phishing indicators and calculates a risk score ranging from 0 to 100. Based on the score, emails are classified into Low, Medium or High risk levels.

The system also provides explanations of triggered indicators and recommended actions to help users understand why an email may be suspicious.

## 2. Key Features

- **Email Input:** Supports pasted raw email content and `.eml` file uploads.
- **Email Parsing:** Extracts sender information, Reply-To, subject, message body, hyperlinks and attachment filenames.
- **Rule-Based Detection:** Evaluates ten predefined phishing indicators.
- **Risk Assessment:** Calculates a weighted risk score from 0 to 100.
- **Risk Classification:** Categorises analysed emails into Low, Medium or High risk levels.
- **Explainable Results:** Displays triggered indicators, explanations and recommended actions.
- **Email Analysis Reset:** Allows users to analyse another email.
- **Database-Free Design:** Does not require a configured database for its current prototype operation.

## 3. Detection Mechanism

The system uses ten predefined rule-based indicators:

| Rule ID | Detection Indicator | Weight |
|---|---|---:|
| R01 | Sender and Reply-To Domain Mismatch | 25 |
| R02 | Public Webmail Impersonation | 15 |
| R03 | Urgent or Coercive Language | 15 |
| R04 | Credential or Sensitive Information Request | 20 |
| R05 | IP Address Used as Host | 25 |
| R06 | High-Risk Top-Level Domain | 15 |
| R07 | Subdomain Obfuscation | 15 |
| R08 | Anchor and Destination Mismatch | 20 |
| R09 | Potentially Dangerous File Extension | 25 |
| R10 | Generic Salutation | 10 |

The risk score is calculated by adding the weights of triggered indicators, with a maximum score of 100.

### Risk Classification

| Risk Level | Score Range |
|---|---:|
| Low | 0–29 |
| Medium | 30–69 |
| High | 70–100 |

The risk score represents a heuristic assessment and is not a probability that an email is malicious.

## 4. Technologies Used

- **Programming Language:** Python 3.13.5
- **Web Framework:** Flask 3.1.3
- **Email Parsing:** Python Email Package
- **HTML Parsing:** BeautifulSoup4 4.15.0
- **Frontend Framework:** Bootstrap 5.3.0
- **Icons:** Bootstrap Icons 1.11.0
- **Development Environment:** Visual Studio 2022
- **Operating System:** Windows 11

## 5. Project Structure

```text
web-based-phishing-email-detection/
│
├── app.py
├── parser.py
├── rules.py
├── scorer.py
├── evaluate.py
├── requirements.txt
├── README.md
├── .gitignore
├── FYP.pyproj
│
└── templates/
    └── index.html
```

### Main Files

- `app.py` – Handles Flask routes, user input and email analysis requests.
- `parser.py` – Extracts relevant information from email content and `.eml` files.
- `rules.py` – Implements the ten predefined phishing detection indicators.
- `scorer.py` – Calculates the risk score and determines the risk classification.
- `evaluate.py` – Performs quantitative evaluation using labelled CSV datasets.
- `requirements.txt` – Lists the required Python packages.
- `templates/index.html` – Contains the web application's user interface.

## 6. Installation and Setup

### Prerequisites

Before running the application, ensure that the following are installed:

- Python 3.13.5 or a compatible Python version.
- pip (Python package installer).

### Step 1: Clone the Repository

```bash
git clone https://github.com/KylinFoo/web-based-phishing-email-detection.git
```

### Step 2: Navigate to the Project Folder

```bash
cd web-based-phishing-email-detection
```

### Step 3: Create a Virtual Environment (Optional)

```bash
python -m venv venv
```

Activate the virtual environment on Windows:

```bash
venv\Scripts\activate
```

### Step 4: Install Dependencies

```bash
pip install -r requirements.txt
```

## 7. Running the Application

Start the Flask application by executing:

```bash
python app.py
```

Open a web browser and visit:

```text
http://127.0.0.1:5000
```

The application's input page will be displayed.

## 8. How to Use

1. Open the web application in a browser.
2. Paste the raw email content into the input area or upload an `.eml` file.
3. Click **Analyse Email** to start the analysis.
4. Review the email summary, risk score and risk classification.
5. Examine the triggered indicators and their explanations.
6. Follow the recommended actions displayed by the system.
7. Click **Analyse Another Email** to analyse another email.

## 9. Dataset Evaluation

The project includes an evaluation script named `evaluate.py` for preliminary quantitative evaluation of the rule-based detection mechanism.

The script uses the following CSV datasets:

- `phishing_email.csv`
- `SpamAssasin.csv`
- `Nigerian_Fraud.csv`
- `Nazario.csv`

These dataset files are not included in this repository. Users must obtain the datasets separately and ensure that their usage complies with the relevant licences and distribution terms.

Place the required CSV files in the project root directory before running the evaluation script.

Execute the following command:

```bash
python evaluate.py
```

The evaluation script compares different score thresholds and calculates metrics such as Accuracy, Precision, Recall, F1-score, False Positive Rate and False Negative Rate.

Note: Some datasets contain phishing samples only. Therefore, False Positive Rate cannot be calculated for those datasets.

## 10. System Constraints and Limitations

- The system uses ten predefined rule-based indicators rather than machine learning.
- Detection results depend on the available email information and predefined rules.
- URLs are inspected statically without accessing external links.
- Attachment filenames and extensions are examined without opening or executing attachment files.
- The current prototype runs locally using the Flask development server.
- The system does not require a configured persistent database.
- Dataset evaluation is preliminary and may be affected by incomplete email headers and MIME information in CSV datasets.

## 11. Future Improvements

Potential future improvements include:

- Expanding the detection rules to identify more phishing techniques.
- Improving the inspection of email headers, hyperlinks and attachment metadata.
- Evaluating the system with more complete `.eml` datasets.
- Conducting formal usability testing with external participants.
- Deploying the application in a production environment with appropriate security hardening.

## 12. Project Information

**Project Title:** Design and Development of a Web-Based Phishing Email Detection System

**Project Type:** Final Year Project (FYP)

**Development Approach:** Waterfall Model

**Detection Approach:** Rule-Based Heuristics
