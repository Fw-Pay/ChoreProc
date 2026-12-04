// Fill these in from the AWS console (see the deploy guide, steps 2 and 4).
// None of these are secrets: they are visible to anyone who opens the page.
window.CHOREPROC_CONFIG = {
  apiUrl: "https://rs12gltl22.execute-api.us-east-2.amazonaws.com",   // API Gateway "Invoke URL"
  cognitoDomain: "https://us-east-2we6ae39vk.auth.us-east-2.amazoncognito.com", // Cognito "Domain"
  clientId: "1a1tqb1ei6h60385udl4k23dnv",                                       // Cognito app client ID
  // Works both locally (http://localhost:8000/) and on CloudFront (https://xxxx.cloudfront.net/).
  // Both addresses must be listed as callback and sign-out URLs in the Cognito app client.
  redirectUri: window.location.origin + "/",
};
