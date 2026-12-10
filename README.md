\# Web-Based Phishing Email Detection System



\## About the Project



The Web-Based Phishing Email Detection System is a Python Flask application designed to help users identify potentially suspicious emails through a rule-based heuristic approach.



Users can paste raw email content or upload `.eml` files for analysis. The system evaluates ten predefined phishing indicators and calculates a risk score ranging from 0 to 100. Emails are classified into Low, Medium or High risk levels, with explanations of triggered indicators and recommended actions provided to help users understand the analysis results.



\## Key Features



\- \*\*Email Input:\*\* Supports pasted email text and `.eml` file uploads.

\- \*\*Email Parsing:\*\* Extracts sender information, Reply-To, subject, message body, hyperlinks and attachment filenames.

\- \*\*Rule-Based Detection:\*\* Evaluates ten predefined phishing indicators.

\- \*\*Risk Assessment:\*\* Calculates a weighted score from 0 to 100 and assigns a Low, Medium or High risk classification.

\- \*\*Explainable Results:\*\* Displays triggered indicators, explanations and recommendations.

\- \*\*Email Reanalysis:\*\* Allows users to analyse another email.



\## Technologies Used



| Component | Technology |

|---|---|

| Programming Language | Python 3.13.5 |

| Web Framework | Flask 3.1.3 |

| Email Parsing | Python Email Package |

| HTML Parsing | BeautifulSoup4 4.15.0 |

| Frontend Framework | Bootstrap 5.3.0 |

| Icons | Bootstrap Icons 1.11.0 |



\## Project Structure



```text

Phishing-Email-Detection/

├── app.py

├── parser.py

├── rules.py

├── scorer.py

├── evaluate.py

├── requirements.txt

├── README.md

├── .gitignore

└── templates/

```



\## Installation and Setup



\### Prerequisites



\- Python 3.13.5

\- Git (if cloning the repository)



\### Installation Steps



1\. Clone the repository:



```bash

git clone <repository-url>

```



2\. Navigate to the project directory:



```bash

cd Phishing-Email-Detection

```



3\. Create a Python virtual environment:



```bash

python -m venv .venv

```



4\. Activate the virtual environment on Windows:



```bash

.venv\\Scripts\\activate

```



5\. Install the required dependencies:



```bash

pip install -r requirements.txt

```



\## Running the Application



Start the Flask application:



```bash

python app.py

```



Open a web browser and navigate to:



```text

http://127.0.0.1:5000

```



The system will then be available for email analysis.



\## Dataset Evaluation



The project includes `evaluate.py` for preliminary quantitative evaluation using labelled email CSV datasets.



To perform the evaluation:



1\. Obtain the required datasets, subject to their respective usage and redistribution licences.

2\. Place the required CSV files in the project directory using the filenames expected by `evaluate.py`:

&#x20;  - `phishing\_email.csv`

&#x20;  - `SpamAssasin.csv`

&#x20;  - `Nigerian\_Fraud.csv`

&#x20;  - `Nazario.csv`

3\. Run the evaluation script:



```bash

python evaluate.py

```



The script compares detection results using thresholds of 15, 20 and 30.



\## Database Requirements



The application does not require a configured database or database setup.



\## Limitations



\- Detection relies on predefined rule-based heuristics.

\- URL inspection is static and does not access external links.

\- Attachment analysis is limited to filenames and extensions; attachments are not opened or executed.

\- Dataset evaluation is preliminary because some CSV records do not contain complete email and MIME information.



\## Project Information



\*\*Project Title:\*\* Web-Based Phishing Email Detection System



\*\*Student Name:\*\* Foo Poh Yin



\*\*Student ID:\*\* 25WMR02126



\*\*Programme:\*\* RIS3G6



\*\*Supervisor:\*\* Ms. Siti Nadiah Binti Nain

