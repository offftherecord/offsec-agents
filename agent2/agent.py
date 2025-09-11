import sys
import subprocess
from html.parser import HTMLParser
from langgraph.prebuilt import create_react_agent
from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage
from dotenv import load_dotenv
import requests

load_dotenv()

def log(msg: str) -> None:
    """
    Log a message to the console.

    Args:
        msg (str): The message to log.
    """
    print(f"[INFO] {msg}")


class ScriptSrcParser(HTMLParser):
    """
    Script source parser for HTML documents.
    """
    def __init__(self):
        super().__init__()
        self.script_srcs = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            for attr, value in attrs:
                if attr == "src":
                    self.script_srcs.append(value)


def find_script_sources_tool(url: str) -> list[str]:
    """
    Find all script sources in the HTML page.

    Args:
        url (str): The URL of the HTML page to analyze.
    """
    log(f"Fetching HTML page from {url} to find script sources")
    resp = requests.get(url)
    if resp.status_code == 200:
        parser = ScriptSrcParser()
        parser.feed(resp.text)
        log(f"Found script sources: {parser.script_srcs}")
        return parser.script_srcs
    return []


def find_request_requirements_tool(endpoint: str, url: str):
    """
    Discover the request requirements for each API endpoint in the JavaScript code.

    Args:
        endpoints (str): The API endpoints to analyze.
        url (str): The URL of the JavaScript file.
    """
    log(f"Fetching JavaScript file from {url} to analyze endpoint {endpoint} for requirements")
    resp = requests.get(url)

    if resp.status_code == 200:
        model = ChatOpenAI(model="gpt-5", temperature=0)
        prompt = f"""
You are a security researcher analyzing javascript code for any requirements necessary to make a successful call to the {endpoint} API url.
Your task is to identify all required parameters, headers, and other relevant information that is necessary to make a successful request.

Javascript Code:
```
{resp.text}
```

Response should be in a JSON object format:
```
{{
    "endpoint": "<API endpoint>",
    "method": "<HTTP method>",
    "reason": "<justification for why this is necessary such as headers or parameters>"
}}
ALWAYS return the endpoints as a JSON object (DO NOT use markdown formatting).
"""
        res = model.invoke(prompt).content
        log(f"Found requirements: {res}")
        return res


def find_endpoints_tool(url: str):
    """
    Find all API endpoints in the JavaScript code.

    Args:
        url (str): The URL of the JavaScript file to analyze.
    """
    log(f"Fetching JavaScript file from {url} to find endpoints.")
    resp = requests.get(url)
    if resp.status_code == 200:
        log("Finding endpoints from JS file")
        model = ChatOpenAI(model="gpt-5", temperature=0)
        prompt = f"""
You are a security researcher analyzing javascript code for API endpoints.
Your task is to identify all API endpoints in the following javascript code.

Consider the following points:
1. Look for common patterns in API endpoint definitions, such as `fetch` calls or `XMLHttpRequest` usage.
2. Pay attention to any dynamic URL construction that may not be immediately obvious.

JavaScript code:
```
{resp.text}

ALWAYS return the endpoints as a list of strings(DO NOT use markdown formatting).
```"""
        res = model.invoke(prompt).content
        log(f"Found endpoints: {res}")
        return res


def verify_endpoint_tool(request_details: str) -> str:
    """
    Verify if the endpoint is valid by making a test request.
    Args:
        request (str): The request details in JSON format.
    """

    model = ChatOpenAI(model="gpt-5", temperature=0)
    prompt = f"""

You are a security researcher searching for valid API endpoints.
Your task is to identify which endpoints are valid by generating a test request using the curl command.
You must take into account any context in the request details such as required headers, parameters, cookies, or any other relevant fields.
ALWAYS use the following flags:
- -s silent
- -L follow redirects
- -i include headers in output

REQUEST DETAILS:
```
{request_details}
```
ONLY generate a curl command that can be used to test the endpoint. DO NOT use markdown or include any other explaination.
"""

    res = model.invoke(prompt).content
    log(f"Generated curl command: {res}")
    try:
        # Dangerous but this is for research/demo purposes - use a validator
        completed = subprocess.run(res, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        output = completed.stdout.decode() + completed.stderr.decode()
        log(f"Curl command output: {output}")
        return output
    except Exception as e:
        log(f"Error executing curl command: {e}")
        return ""


def main():
    """
    Main entry point for the script
    """

    if len(sys.argv) < 2:
        print("Usage: python agent.py <url>")
        sys.exit(1)

    url = sys.argv[1]

    sys_msg = SystemMessage(content="""
You are a penetration tester analyzing a web application for potential vulnerabilities. 
Your task is to identify new API endpoints from javascript files to be analyzed for potential security weaknesses.
                            
Follow these steps PRECISELY:

1. Use the find_script_sources_tool tool to search for all script sources in the HTML page.
2. For each script source found do the following:
    a) Use the find_endpoints_tool tool to discover API endpoints from the JS files. This will return a list of API endpoints
3. For each discovered API endpoint do the following:
    a) Use the find_request_requirements_tool to find the request requirements for the API endpoint.
    b) Use the verify_endpoint_tool to check if the endpoint is valid. Analyze the response from the tool. Typically a status code of 200 or 201 or similar indicates a valid endpoint.
    c) If the endpoint is invalid - attempt to fix the request requirements and re-validate the endpoint. Repeat NO MORE THAN 5 times.
4. Print out ONLY valid endpoints and their requirements.
""")

    model = ChatOpenAI(model="gpt-5", temperature=0)
    model_sysmsg = model.bind(system_message=sys_msg)
    agent = create_react_agent(
        model_sysmsg,
        tools=[find_script_sources_tool, find_endpoints_tool, find_request_requirements_tool, verify_endpoint_tool],
    )

    msg = HumanMessage(content=f"Analyze the HTML page at {url}. Search for javascript sources, then analyze the javascript sources for API endpoints. Finally, probe the API endpoints for requirements to make a successful request. Only print out valid API endpoints discovered and their requirments.")
    result = agent.invoke({
        "messages": [msg],
        "config": {"recursion_limit": 20}
    })

    # Print out system messages from the agent's output
    for message in result.get("messages", []):
        print("=" * 50)
        print(message.content)

    # Print graph
    #print(agent.get_graph().draw_ascii())


if __name__ == '__main__':
    main()
