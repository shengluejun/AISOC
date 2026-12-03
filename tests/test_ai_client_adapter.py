
import unittest

from unittest.mock import patch, Mock

from investigation.ai_client_adapter import (
    create_ai_client,
    DEFAULT_MODEL
)


class TestAIClientAdapter(unittest.TestCase):

    def setUp(self):

        self.mock_client = Mock()

        self.mock_response = Mock()

        self.mock_response.output_text = (
            '{"summary":"Example analysis"}'
        )

        self.mock_client.responses.create.return_value = (
            self.mock_response
        )

        patcher = patch(
            "investigation.ai_client_adapter.get_client",
            return_value=self.mock_client
        )

        self.mock_get_client = patcher.start()

        self.addCleanup(patcher.stop)

    def test_returns_callable(self):

        client = create_ai_client()

        self.assertTrue(callable(client))

    def test_default_model(self):

        client = create_ai_client()

        client(
            system_prompt="System rules",
            user_prompt="Synthetic evidence"
        )

        args = (
            self.mock_client.responses.create
            .call_args.kwargs
        )

        self.assertEqual(
            args["model"], DEFAULT_MODEL
        )

    def test_custom_model(self):

        client = create_ai_client(
            model="example-model"
        )

        client(
            system_prompt="System rules",
            user_prompt="Synthetic evidence"
        )

        args = (
            self.mock_client.responses.create
            .call_args.kwargs
        )

        self.assertEqual(
            args["model"], "example-model"
        )

    def test_system_and_user_separated(self):

        client = create_ai_client()

        client(
            system_prompt="System rules",
            user_prompt="Synthetic evidence"
        )

        args = (
            self.mock_client.responses.create
            .call_args.kwargs
        )

        self.assertEqual(
            args["instructions"], "System rules"
        )

        self.assertEqual(
            args["input"], "Synthetic evidence"
        )

    def test_response_storage_disabled(self):

        client = create_ai_client()

        client("System rules", "Evidence")

        args = (
            self.mock_client.responses.create
            .call_args.kwargs
        )

        self.assertIs(args["store"], False)

    def test_no_tools_provided(self):

        client = create_ai_client()

        client("System rules", "Evidence")

        args = (
            self.mock_client.responses.create
            .call_args.kwargs
        )

        self.assertNotIn("tools", args)
        self.assertNotIn("tool_choice", args)

    def test_client_reused(self):

        client = create_ai_client()

        client("System rules", "Evidence A")
        client("System rules", "Evidence B")

        self.mock_get_client.assert_called_once()

        self.assertEqual(
            self.mock_client.responses.create
            .call_count,
            2
        )

    def test_output_text_returned(self):

        client = create_ai_client()

        result = client(
            "System rules",
            "Evidence"
        )

        self.assertEqual(
            result,
            self.mock_response.output_text
        )

    def test_empty_output_rejected(self):

        self.mock_response.output_text = " "

        client = create_ai_client()

        with self.assertRaises(ValueError):

            client("System rules", "Evidence")

    def test_invalid_model_rejected(self):

        with self.assertRaises(ValueError):

            create_ai_client(model="")

        self.mock_get_client.assert_not_called()

    def test_invalid_prompt_rejected(self):

        client = create_ai_client()

        with self.assertRaises(TypeError):

            client(
                system_prompt=None,
                user_prompt="Evidence"
            )

        self.mock_client.responses.create.assert_not_called()

    def test_api_error_propagated(self):

        self.mock_client.responses.create.side_effect = (
            RuntimeError("API unavailable")
        )

        client = create_ai_client()

        with self.assertRaises(RuntimeError):

            client("System rules", "Evidence")


if __name__ == "__main__":

    unittest.main(verbosity=2)
