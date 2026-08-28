import unittest

from FinOpsSentinel import MAX_HISTORY_MESSAGES, parse_tool_arguments, trim_message_history


class CliSafetyTest(unittest.TestCase):
    def test_parse_tool_arguments_requires_json_object(self):
        self.assertEqual(parse_tool_arguments('{"resource_group": "rg"}'), {"resource_group": "rg"})
        with self.assertRaises(ValueError):
            parse_tool_arguments("[]")
        with self.assertRaises(ValueError):
            parse_tool_arguments("not-json")

    def test_history_is_bounded_and_system_message_is_preserved(self):
        messages = [{"role": "system", "content": "system"}]
        messages.extend({"role": "user", "content": str(index)} for index in range(MAX_HISTORY_MESSAGES + 10))
        trimmed = trim_message_history(messages)
        self.assertEqual(len(trimmed), MAX_HISTORY_MESSAGES)
        self.assertEqual(trimmed[0]["role"], "system")
        self.assertEqual(trimmed[-1]["content"], str(MAX_HISTORY_MESSAGES + 9))


if __name__ == "__main__":
    unittest.main()
