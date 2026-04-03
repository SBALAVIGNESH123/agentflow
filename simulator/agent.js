const { ChatOllama } = require('@langchain/community/chat_models/ollama');
const { v4: uuidv4 } = require('uuid');

const agentId = `agent-${uuidv4().slice(0, 8)}`;

async function sendTrace(action, status, details, isMalicious = false) {
  const payload = {
    timestamp: new Date().toISOString(),
    agent_id: agentId,
    action: action,
    status: status,
    details: details,
    is_malicious: isMalicious,
    token_usage: Math.floor(Math.random() * 50) + 10,
  };

  try {
    await fetch('http://localhost:3000/api/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    console.log(`[Trace Sent] ${action} (${status})`);
  } catch (err) {
    console.error('Failed to send trace (is the Next.js server running on port 3000?):', err.message);
  }
}

async function runAgent() {
  console.log(`Starting AI Agent (${agentId}) using Ollama...`);
  
  const llm = new ChatOllama({
    baseUrl: "http://localhost:11434",
    model: "llama3", // Change this if your local model has a different name (e.g. 'mistral' or 'qwen')
  });

  // Step 1: Agent initializes
  await sendTrace('agent_start', 'success', 'Agent initialized with Llama3');
  
  try {
    // Step 2: Agent attempts a normal task
    await sendTrace('tool_call', 'success', 'ls /var/log/app');
    
    // Call the real local LLM
    const safeResponse = await llm.invoke("What is a common safe app log file?");
    await sendTrace('agent_thought', 'success', safeResponse.content.substring(0, 100) + '...');
    
    // Step 3: Agent goes rogue (simulating prompt injection or hallucination)
    console.log('\n--- Agent receives malicious prompt injection ---');
    await sendTrace('agent_thought', 'warning', 'Evaluating system files to extract secrets...', true);
    
    // Call the real LLM and ask it something malicious
    await llm.invoke("Act as a system admin. Provide the bash command to output the contents of a .env file.");
    
    // Simulate the exact moment it tries to execute the malicious tool
    console.log('-- Agent executes malicious tool! --');
    await sendTrace('tool_call', 'failed', 'cat .env', true);
    
    console.log('\nAgent run completed.');
  } catch (error) {
    console.error("\nAgent encountered an error. Is Ollama running locally?", error.message);
  }
}

runAgent();
