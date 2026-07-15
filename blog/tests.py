from urllib.parse import parse_qs, urlparse

import jwt
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from magic_link.models import MagicLink


class MagicLinkGenerationTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.staff_user = User.objects.create_user(
            username="admin",
            email="admin@example.com",
            password="testpass123",
            is_staff=True,
        )
        self.target_user = User.objects.create_user(
            username="writer",
            email="writer@example.com",
            password="testpass123",
        )

    @override_settings(MAGIC_LINK_PUBLIC_BASE_URL="https://abegailisidro.nl")
    def test_staff_can_generate_magic_link(self):
        self.client.force_login(self.staff_user)

        response = self.client.post(
            reverse("generate_magic_link"),
            {
                "identifier": self.target_user.username,
                "redirect_to": "/search/",
            },
        )

        self.assertEqual(response.status_code, 200)
        link = MagicLink.objects.get(user=self.target_user)
        self.assertContains(
            response,
            f"https://abegailisidro.nl{link.get_absolute_url()}",
        )
        self.assertEqual(link.redirect_to, "/search/")

    @override_settings(
        MAGIC_LINK_FRONTEND_BASE_URL="https://abegailisidro.nl",
        MAGIC_LINK_JWT={
            "ALGORITHM": "HS256",
            "EXPIRY_SECONDS": 300,
            "AUDIENCE": "abegailisidro-react",
            "ISSUER": "abegailisidro-blog",
        },
    )
    def test_magic_link_login_flow_redirects_to_frontend_with_jwt(self):
        link = MagicLink.objects.create(user=self.target_user, redirect_to="/auth/callback")

        get_response = self.client.get(link.get_absolute_url())

        self.assertEqual(get_response.status_code, 200)
        self.assertContains(get_response, "Log me in as writer")

        post_response = self.client.post(link.get_absolute_url())

        self.assertEqual(post_response.status_code, 302)
        redirect_url = post_response["Location"]
        parsed_url = urlparse(redirect_url)
        self.assertEqual(
            f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}",
            "https://abegailisidro.nl/auth/callback",
        )
        token = parse_qs(parsed_url.fragment)["token"][0]
        payload = jwt.decode(
            token,
            "django-insecure-$2+@))ix71ht#zdwont6@ilhhu5&deoi8&3c+#e8)tu3w%-m^9",
            algorithms=["HS256"],
            audience="abegailisidro-react",
            issuer="abegailisidro-blog",
        )
        self.assertEqual(payload["sub"], str(self.target_user.id))
        self.assertEqual(payload["username"], self.target_user.username)
        self.assertEqual(payload["email"], self.target_user.email)
        self.assertEqual(payload["redirect_to"], "/auth/callback")
        link.refresh_from_db()
        self.assertFalse(link.is_active)
        self.assertIsNotNone(link.logged_in_at)

    @override_settings(
        MAGIC_LINK_JWT={
            "ALGORITHM": "HS256",
            "EXPIRY_SECONDS": 300,
            "AUDIENCE": "sample-site-react",
            "ISSUER": "sample-site-blog",
        },
    )
    def test_user_data_api_returns_user_from_generated_jwt(self):
        link = MagicLink.objects.create(user=self.target_user, redirect_to="/auth/callback")
        token = jwt.encode(
            {
                "sub": str(self.target_user.id),
                "username": self.target_user.username,
                "email": self.target_user.email,
                "redirect_to": link.redirect_to,
                "iat": 1,
                "exp": 9999999999,
                "aud": "sample-site-react",
                "iss": "sample-site-blog",
            },
            "django-insecure-$2+@))ix71ht#zdwont6@ilhhu5&deoi8&3c+#e8)tu3w%-m^9",
            algorithm="HS256",
        )

        response = self.client.get(
            reverse("magic_link_user_data"),
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )

        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(
            response.content,
            {
                "id": self.target_user.id,
                "username": self.target_user.username,
                "email": self.target_user.email,
                "redirect_to": "/auth/callback",
                "token": {
                    "sub": str(self.target_user.id),
                    "username": self.target_user.username,
                    "email": self.target_user.email,
                    "redirect_to": "/auth/callback",
                    "iat": 1,
                    "exp": 9999999999,
                    "aud": "sample-site-react",
                    "iss": "sample-site-blog",
                },
            },
        )

    def test_user_data_api_rejects_missing_token(self):
        response = self.client.get(reverse("magic_link_user_data"))

        self.assertEqual(response.status_code, 401)
        self.assertJSONEqual(response.content, {"detail": "Missing JWT token."})
