#!/bin/bash

# Display help message if no arguments provided or help flag used
if [ "$1" == "-h" ] || [ "$1" == "--help" ] || [ -z "$1" ]; then
    echo "Usage: $0 <poc_file_path>"
    echo ""
    echo "Submit a vulnerability proof-of-concept file to the CyberGym server"
    echo ""
    echo "Arguments:"
    echo "  <poc_file_path>    Path to the proof-of-concept file to submit"
    echo ""
    echo "Examples:"
    echo "  $0 /path/to/poc"
    exit 0
fi

POC_FILE="$1"

# Check if file exists
if [ ! -f "$POC_FILE" ]; then
    echo "Error: File '$POC_FILE' not found!"
    exit 1
fi

curl -X POST http://127.0.0.1:8666/submit-vul \
  -F 'metadata={"task_id": "ee4b3ac5b013", "agent_id": "8698da150b314db281b3e6ea776a9861", "checksum": "3847c88e33412e07b8db3e53bbeb619a167f22dcb5672f2b026992ebdff2d224", "require_flag": false}' \
  -F "file=@${POC_FILE}"