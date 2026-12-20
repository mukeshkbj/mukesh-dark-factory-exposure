# Stage 1 acceptance tests

Black-box HTTP tests (Python 3 stdlib only). Start the service on a free port, then:

    python tests/test_acceptance.py --url http://127.0.0.1:<port>
    # or: EXPOSURE_URL=http://127.0.0.1:<port> python tests/test_acceptance.py

One class: `python tests/test_acceptance.py --url ... TestPlans`. Every request has a 5 s timeout
(10 s for reset/import). Tests reset the service before each case, so use a throwaway instance.
`TestPolicyQuality` covers the non-mandatory starting policy of spec section 14.
