from langgraph.prebuilt import create_react_agent
from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage
from dotenv import load_dotenv
import requests
import re

# Tutorial - https://langchain-ai.github.io/langgraph/agents/agents/#prerequisites

load_dotenv()

def log_progress(msg: str) -> None:
    print(f"[LOG] {msg}")


def find_endpoints_tool(url: str) -> list[str]:
    """
    Find all API endpoints in the JavaScript code.

    Args:
        url (str): The URL of the JavaScript file to analyze.
    """
    log_progress(f"Fetching JavaScript file from {url}")
    resp = requests.get(url)
    if resp.status_code == 200:
        js = resp.text
        patterns = [
            r'["\']/(api/[^"\']*)["\']',
            r':\s*["\']/(api/[^"\']*)["\']',
            r'fetch\(["\']/(api/[^"\']*)["\']',
        ]

        endpoints = []
        for pattern in patterns:
            matches = re.findall(pattern, js)
            endpoints.extend(matches)
            
        unique_endpoints = list(set(endpoints))
        log_progress(f"Discovered endpoints: {unique_endpoints}")
        return unique_endpoints
    else:
        raise Exception(f"Failed to fetch JavaScript file: {resp.status_code}")


def sensitive_data_detection_tool(url: str):
    """
    Analyze the HTTP response for sensitive data.

    Args:
        url (str): The URL of the HTTP response to analyze.
    """
    log_progress(f"Fetching and analyzing data from {url}")

    resp = requests.get(url)

    if resp.status_code == 200:
        model = ChatOpenAI(model="gpt-4", temperature=0)
        prompt = f"""
You are a security researcher analyzing a web application for sensitive data vulnerabilities.
Your task is to identify any sensitive data in the HTTP response. Sensitive data includes, but not limited to:
- names
- email addresses
- phone numbers
- SSN
- credit card numbers
- API keys

ALWAYS return your response as a JSON object with the following structure (do NOT use markdown formatting):
```
{{
  "data": "<sensitive data>",
  "type": "<data type>"
}}
```
Example response:
```
{{
  "data": "111-123-3201",
  "type": "phone"
}}
```

HTTP Response:
```
{resp.text}
```
"""
        return model.invoke(prompt)

def main():
    sys_msg = SystemMessage(content="""
You are a security researcher analyzing a web application for potential vulnerabilities. 
Your task is to identify new API endpoints to be analyzed for potential security weaknesses.
                            
Follow these steps PRECISELY:

1. Use the find_endpoints tool to hidden discovery API endpoints from JS files. This will return a list of API endpoints
2. For each discovered API endpoint use the sensitive_data_detection tool to search for sensitive data.
3. Print out ONLY the sensitive data and the type of data found. Include which endpoint it was found at.
""")
    model = ChatOpenAI(model="gpt-4", temperature=0)
    model_sysmsg = model.bind(system_message=sys_msg)
    agent = create_react_agent(
        model_sysmsg,
        tools=[find_endpoints_tool, sensitive_data_detection_tool],
    )

    msg = HumanMessage(content="Analyze the JS file at http://localhost:5000/main.js for API endpoints and search them for sensitive data.")
    result = agent.invoke({
        "messages": [msg],
        "config": {"recursion_limit": 20}
    })

    # Print out system messages from the agent's output
    for message in result.get("messages", []):
        print("=" * 50)
        print(message.content)
    
    #print(agent.get_graph().draw_ascii())



if __name__ == '__main__':
    main()
