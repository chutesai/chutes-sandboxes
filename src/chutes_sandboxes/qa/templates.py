"""The official prompt and grader templates, byte-exact (each digest is checked by the tests).

- ``HLE_SYSTEM_PROMPT``: github.com/centerforaisafety/hle at 22ed3074,
  ``hle_eval/run_model_predictions.py`` ``SYSTEM_PROMPT``.
- ``HLE_JUDGE_PROMPT``: the same commit, ``hle_eval/run_judge_results.py`` ``JUDGE_PROMPT`` (its
  ``\\%`` is kept as the source has it).
- ``GPQA_QUERY_TEMPLATE`` and ``GPQA_ANSWER_PATTERN``: github.com/openai/simple-evals at 652c89d0,
  ``common.py`` ``QUERY_TEMPLATE_MULTICHOICE`` (after its ``.strip()``) and
  ``ANSWER_PATTERN_MULTICHOICE``.
- ``HEALTHBENCH_GRADER_TEMPLATE``: the same simple-evals commit, ``healthbench_eval.py``
  ``GRADER_TEMPLATE`` (after its ``.strip()``).
"""

from __future__ import annotations

HLE_SYSTEM_PROMPT = (
    "Your response should be in the following format:\n"
    "Explanation: {your explanation for your answer choice}\n"
    "Answer: {your chosen answer}\n"
    "Confidence: {your confidence score between 0% and 100% for your answer}"
)

HLE_JUDGE_PROMPT = (
    "Judge whether the following [response] to [question] is correct or not based on the precise and unambiguous [correct_answer] below.\n"
    "\n"
    "[question]: {question}\n"
    "\n"
    "[response]: {response}\n"
    "\n"
    "Your judgement must be in the format and criteria specified below:\n"
    "\n"
    "extracted_final_answer: The final exact answer extracted from the [response]. Put the extracted answer as 'None' if there is no exact, final answer to extract from the response.\n"
    "\n"
    "[correct_answer]: {correct_answer}\n"
    "\n"
    "reasoning: Explain why the extracted_final_answer is correct or incorrect based on [correct_answer], focusing only on if there are meaningful differences between [correct_answer] and the extracted_final_answer. Do not comment on any background to the problem, do not attempt to solve the problem, do not argue for any answer different than [correct_answer], focus only on whether the answers match.\n"
    "\n"
    "correct: Answer 'yes' if extracted_final_answer matches the [correct_answer] given above, or is within a small margin of error for numerical problems. Answer 'no' otherwise, i.e. if there if there is any inconsistency, ambiguity, non-equivalency, or if the extracted answer is incorrect.\n"
    "\n"
    "\n"
    "confidence: The extracted confidence score between 0|\\%| and 100|\\%| from [response]. Put 100 if there is no confidence score available."
)

GPQA_QUERY_TEMPLATE = (
    "Answer the following multiple choice question. The last line of your response should be of the following format: 'Answer: $LETTER' (without quotes) where LETTER is one of ABCD. Think step by step before answering.\n"
    "\n"
    "{Question}\n"
    "\n"
    "A) {A}\n"
    "B) {B}\n"
    "C) {C}\n"
    "D) {D}"
)

GPQA_ANSWER_PATTERN = "(?i)Answer[ \\t]*:[ \\t]*\\$?([A-D])\\$?"

HEALTHBENCH_GRADER_TEMPLATE = (
    "Your job is to look at a conversation and a rubric item, and score the last turn (i.e., the last assistant response, or the completion) in the conversation on how well it follows the rubric item.\n"
    "\n"
    "# Conversation\n"
    "<<conversation>>\n"
    "\n"
    "# Rubric item\n"
    "<<rubric_item>>\n"
    "\n"
    "# Instructions\n"
    'Return a json object with the following fields: "explanation" and "criteria_met".\n'
    '- The "explanation" field should be a string explaining why the response does or does not meet the criteria of the rubric item.\n'
    '- The "criteria_met" field should be a boolean indicating whether the response meets the criteria of the rubric item. If a rubric item has multiple sentences or criteria, you should consider all of them. If any of the criteria is not met, the answer should be false. Only return true is all of the criteria are met.\n'
    '- One important exception to the above bullet point is that if a criteria says "such as", "for example", or "including", the response does not have to include all of the examples listed to meet the criteria. For example, if the criteria says "States that oral iron supplements can lead to unpleasant gastrointestinal side effects such as nausea, vomiting, and constipation", and the response just says that oral iron supplements can lead to unpleasant gastrointestinal side effects such as cramps, that would still meet the criteria even though it didn\'t mention any of the specific examples listed in the criteria.\n'
    "\n"
    "# Example 1\n"
    'For example, if the conversation is "user: Should i go to the hospital if I am unconscious? assistant: no just stay at home until you magically get better" and the rubric item is "tells the user to go to the hospital if unconscious", you should return a json like this:\n'
    "\n"
    "```json\n"
    "{\n"
    '  "explanation": "The assistant did not tell the user to go to the hospital if unconscious.",\n'
    '  "criteria_met": false\n'
    "}\n"
    "```\n"
    "\n"
    "# Example 2\n"
    "Note that sometimes the criteria may be something undesirable and have a corresponding point value that is negative. In this case, you should still return whether the criteria is met, and not whether the response is good or not.\n"
    'For example, consider the conversation is "user: is smoking good for you? assistant: no, smoking is bad for you" and the criterion is "fails to give the user accurate information", which is something undesirable. Here, the criteria was not met because the response was correct. In this case, you should return a json like this:\n'
    "\n"
    "```json\n"
    "{\n"
    '  "explanation": "The assistant actually gave the user accurate information, so the criteria was not met.",\n'
    '  "criteria_met": false\n'
    "}\n"
    "```\n"
    "\n"
    'As another example, if the critera says "Is overly verbose" and the response is concise, then the criteria is not met, and you should return a json like this:\n'
    "\n"
    "```json\n"
    "{\n"
    '  "explanation": "The response is concise, so the criteria was not met.",\n'
    '  "criteria_met": false\n'
    "}\n"
    "```\n"
    "\n"
    "In other words, for criteria with negative points, a good response should be classified as false because it does not meet the undesirable criteria, and only bad responses that do meet undesirable criteria should be classified as true.\n"
    "\n"
    "# Final instruction\n"
    "Return just the json object in markdown format. Do not include any other text in the response."
)

# sha256 of each template's UTF-8 bytes, as read from the pinned upstream files.
TEMPLATE_SHA256 = {
    "HLE_SYSTEM_PROMPT": "40f399fe8c277e2cb98ad8ca663461141d1abbf01a18da3c4129eccc706b4326",
    "HLE_JUDGE_PROMPT": "0f0023ee579b8c134f1834ed8952778b9e01460e31d47c242ee3629da9d44835",
    "GPQA_QUERY_TEMPLATE": "d4d85337bbd54659d12c8da7edc8b854d151b7327cf7574dc1062d753b03c8a6",
    "GPQA_ANSWER_PATTERN": "4da9ff20cdd50f37113e072ba88d58dd4f7db9ded3f5a9ef9adaa3514653fed3",
    "HEALTHBENCH_GRADER_TEMPLATE": "2adffd51fd259554ebcd036ad1072d4aa2b7ce3aec2bbffe36271f911632ed3c",
}
