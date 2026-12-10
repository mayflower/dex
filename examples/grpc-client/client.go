package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/dexidp/dex/api/v2"
)

func newDexClient(hostAndPort, caPath, clientCrt, clientKey string) (api.DexClient, error) {
	cPool := x509.NewCertPool()
	caCert, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("invalid CA crt file: %s", caPath)
	}
	if cPool.AppendCertsFromPEM(caCert) != true {
		return nil, fmt.Errorf("failed to parse CA crt")
	}

	clientCert, err := tls.LoadX509KeyPair(clientCrt, clientKey)
	if err != nil {
		return nil, fmt.Errorf("invalid client crt file: %s", caPath)
	}

	clientTLSConfig := &tls.Config{
		RootCAs:      cPool,
		Certificates: []tls.Certificate{clientCert},
	}
	creds := credentials.NewTLS(clientTLSConfig)

	conn, err := grpc.Dial(hostAndPort, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, fmt.Errorf("dial: %v", err)
	}
	return api.NewDexClient(conn), nil
}

func createPassword(cli api.DexClient) error {
	p := api.Password{
		Email: "test@example.com",
		// bcrypt hash of the value "test1" with cost 10
		Hash:     []byte("$2a$10$XVMN/Fid.Ks4CXgzo8fpR.iU1khOMsP5g9xQeXuBm1wXjRX8pjUtO"),
		Username: "test",
		UserId:   "test",
	}

	createReq := &api.CreatePasswordReq{
		Password: &p,
	}

	// Create password.
	if resp, err := cli.CreatePassword(context.TODO(), createReq); err != nil || resp.AlreadyExists {
		if resp != nil && resp.AlreadyExists {
			return fmt.Errorf("Password %s already exists", createReq.Password.Email)
		}
		return fmt.Errorf("failed to create password: %v", err)
	}
	log.Printf("Created password with email %s", createReq.Password.Email)

	// List all passwords.
	resp, err := cli.ListPasswords(context.TODO(), &api.ListPasswordReq{})
	if err != nil {
		return fmt.Errorf("failed to list password: %v", err)
	}

	log.Print("Listing Passwords:\n")
	for _, pass := range resp.Passwords {
		log.Printf("%+v", pass)
	}

	// Verifying correct and incorrect passwords
	log.Print("Verifying Password:\n")
	verifyReq := &api.VerifyPasswordReq{
		Email:    "test@example.com",
		Password: "test1",
	}
	verifyResp, err := cli.VerifyPassword(context.TODO(), verifyReq)
	if err != nil {
		return fmt.Errorf("failed to run VerifyPassword for correct password: %v", err)
	}
	if !verifyResp.Verified {
		return fmt.Errorf("failed to verify correct password: %v", verifyResp)
	}
	log.Printf("properly verified correct password: %t\n", verifyResp.Verified)

	badVerifyReq := &api.VerifyPasswordReq{
		Email:    "test@example.com",
		Password: "wrong_password",
	}
	badVerifyResp, err := cli.VerifyPassword(context.TODO(), badVerifyReq)
	if err != nil {
		return fmt.Errorf("failed to run VerifyPassword for incorrect password: %v", err)
	}
	if badVerifyResp.Verified {
		return fmt.Errorf("verify returned true for incorrect password: %v", badVerifyResp)
	}
	log.Printf("properly failed to verify incorrect password: %t\n", badVerifyResp.Verified)

	log.Print("Listing Passwords:\n")
	for _, pass := range resp.Passwords {
		log.Printf("%+v", pass)
	}

	deleteReq := &api.DeletePasswordReq{
		Email: p.Email,
	}

	// Delete password with email = test@example.com.
	if resp, err := cli.DeletePassword(context.TODO(), deleteReq); err != nil || resp.NotFound {
		if resp != nil && resp.NotFound {
			return fmt.Errorf("Password %s not found", deleteReq.Email)
		}
		return fmt.Errorf("failed to delete password: %v", err)
	}
	log.Printf("Deleted password with email %s", deleteReq.Email)

	return nil
}

func createAndListClients(cli api.DexClient) error {
	client := &api.Client{
		Id:           "example-client",
		Secret:       "example-secret",
		RedirectUris: []string{"http://localhost:8080/callback"},
		TrustedPeers: []string{},
		Public:       false,
		Name:         "Example Client",
		LogoUrl:      "http://example.com/logo.png",
	}

	createReq := &api.CreateClientReq{
		Client: client,
	}

	if resp, err := cli.CreateClient(context.TODO(), createReq); err != nil || resp.AlreadyExists {
		if resp != nil && resp.AlreadyExists {
			log.Printf("Client %s already exists", createReq.Client.Id)
		} else {
			return fmt.Errorf("failed to create client: %v", err)
		}
	} else {
		log.Printf("Created client with ID %s", createReq.Client.Id)
	}

	listResp, err := cli.ListClients(context.TODO(), &api.ListClientReq{})
	if err != nil {
		return fmt.Errorf("failed to list clients: %v", err)
	}

	log.Print("Listing Clients:\n")
	for _, client := range listResp.Clients {
		log.Printf("ID: %s, Name: %s, Public: %t, RedirectURIs: %v",
			client.Id, client.Name, client.Public, client.RedirectUris)
	}

	deleteReq := &api.DeleteClientReq{
		Id: client.Id,
	}

	if resp, err := cli.DeleteClient(context.TODO(), deleteReq); err != nil || resp.NotFound {
		if resp != nil && resp.NotFound {
			return fmt.Errorf("Client %s not found", deleteReq.Id)
		}
		return fmt.Errorf("failed to delete client: %v", err)
	}
	log.Printf("Deleted client with ID %s", deleteReq.Id)

	return nil
}

// createAndListResources registers a protected resource (an API) whose
// tokens one client may obtain with client credentials, lists the
// resources and deletes it again (docs/agent-identity/resources.md).
func createAndListResources(cli api.DexClient) error {
	resource := &api.Resource{
		Id:                         "https://orders.example.com/api",
		Name:                       "Orders API",
		Scopes:                     []string{"orders.read", "orders.write"},
		AccessTokenLifetimeSeconds: 300,
		Grants: []*api.ResourceGrant{{
			ClientId:   "billing-service",
			GrantTypes: []string{"client_credentials"},
			Scopes:     []string{"orders.read"},
		}},
	}

	if resp, err := cli.CreateResource(context.TODO(), &api.CreateResourceReq{Resource: resource}); err != nil {
		return fmt.Errorf("failed to create resource: %v", err)
	} else if resp.AlreadyExists {
		log.Printf("Resource %s already exists", resource.Id)
	} else {
		log.Printf("Created resource %s", resource.Id)
	}

	listResp, err := cli.ListResources(context.TODO(), &api.ListResourceReq{})
	if err != nil {
		return fmt.Errorf("failed to list resources: %v", err)
	}

	log.Print("Listing Resources:\n")
	for _, r := range listResp.Resources {
		log.Printf("ID: %s, Name: %s, Scopes: %v, Grants: %d", r.Id, r.Name, r.Scopes, len(r.Grants))
	}

	if resp, err := cli.DeleteResource(context.TODO(), &api.DeleteResourceReq{Id: resource.Id}); err != nil || resp.NotFound {
		if resp != nil && resp.NotFound {
			return fmt.Errorf("Resource %s not found", resource.Id)
		}
		return fmt.Errorf("failed to delete resource: %v", err)
	}
	log.Printf("Deleted resource %s", resource.Id)

	return nil
}

// disableAndEnableClient disables a client through its authorization
// control, which stops new tokens and retires the ones it holds, lists the
// controls and enables it again; the retired tokens stay retired
// (docs/agent-identity/lifecycle.md).
func disableAndEnableClient(cli api.DexClient) error {
	target := &api.AuthorizationTarget{Scope: "client", ClientId: "billing-service"}

	resp, err := cli.UpdateAuthorizationControl(context.TODO(), &api.UpdateAuthorizationControlReq{
		Target: target,
		Action: api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE,
		Reason: "example: key compromise",
	})
	if err != nil {
		return fmt.Errorf("failed to disable client: %v", err)
	}
	log.Printf("Disabled client %s: disabled=%t, revoked before %d", target.ClientId, resp.Control.Disabled, resp.Control.RevokedBefore)

	listResp, err := cli.ListAuthorizationControls(context.TODO(), &api.ListAuthorizationControlsReq{})
	if err != nil {
		return fmt.Errorf("failed to list authorization controls: %v", err)
	}

	log.Print("Listing Authorization Controls:\n")
	for _, c := range listResp.Controls {
		log.Printf("Scope: %s, Client: %s, Disabled: %t, Reason: %s", c.Target.Scope, c.Target.ClientId, c.Disabled, c.Reason)
	}

	if _, err := cli.UpdateAuthorizationControl(context.TODO(), &api.UpdateAuthorizationControlReq{
		Target: target,
		Action: api.AuthorizationAction_AUTHORIZATION_ACTION_ENABLE,
		Reason: "example: key rotated",
	}); err != nil {
		return fmt.Errorf("failed to enable client: %v", err)
	}
	log.Printf("Enabled client %s", target.ClientId)

	return nil
}

func main() {
	caCrt := flag.String("ca-crt", "", "CA certificate")
	clientCrt := flag.String("client-crt", "", "Client certificate")
	clientKey := flag.String("client-key", "", "Client key")
	flag.Parse()

	if *clientCrt == "" || *caCrt == "" || *clientKey == "" {
		log.Fatal("Please provide CA & client certificates and client key. Usage: ./client --ca-crt=<path ca.crt> --client-crt=<path client.crt> --client-key=<path client key>")
	}

	client, err := newDexClient("127.0.0.1:5557", *caCrt, *clientCrt, *clientKey)
	if err != nil {
		log.Fatalf("failed creating dex client: %v ", err)
	}

	if err := createPassword(client); err != nil {
		log.Fatalf("testPassword failed: %v", err)
	}

	if err := createAndListClients(client); err != nil {
		log.Fatalf("testClients failed: %v", err)
	}

	if err := createAndListResources(client); err != nil {
		log.Fatalf("testResources failed: %v", err)
	}

	if err := disableAndEnableClient(client); err != nil {
		log.Fatalf("testAuthorizationControls failed: %v", err)
	}
}
