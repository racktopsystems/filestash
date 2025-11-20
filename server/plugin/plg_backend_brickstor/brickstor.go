package plg_backend_brickstor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/defaults"
	"github.com/aws/aws-sdk-go/aws/request"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/s3"
	"github.com/aws/aws-sdk-go/service/s3/s3manager"
	"github.com/mickael-kerjean/filestash/server/common"

	"io"
	"os"
	"path/filepath"
	"strings"
)

// migrate to: aws-sdk-go-v2

type BsrBackend struct {
	client     *s3.S3
	uploader   *s3manager.Uploader
	config     *aws.Config
	Context    context.Context
	threadSize int
	timeout    time.Duration
}

var users map[string]string = map[string]string{
	"bsradmin:racktop": "SU09Y46HYNHX1HC3PESN:LXIDM1HOBOHKOHZX8921T2472H985I4LYSXJFLWN",
}

func login(user, password string) (*credentials.StaticProvider, error) {
	if v, ok := users[fmt.Sprintf("%s:%s", user, password)]; ok {
		creds := strings.SplitN(v, ":", 2)
		if len(creds) == 2 {
			return &credentials.StaticProvider{Value: credentials.Value{
				AccessKeyID:     creds[0],
				SecretAccessKey: creds[1],
			}}, nil
		}
	}
	return nil, common.ErrNotAuthorized
}

func init() {
	common.Backend.Register("brickstor", BsrBackend{})
}

func (bsr BsrBackend) Init(params map[string]string, app *common.App) (common.IBackend, error) {

	endpoint := params["endpoint"]
	user := params["username"]
	password := params["password"]
	tlsCertThumb := params["cert_thumbprint"]

	cred, err := login(user, password)
	if err != nil {
		return nil, err
	}

	var timeout time.Duration
	if secs, err := strconv.Atoi(params["timeout"]); err == nil {
		timeout = time.Duration(secs) * time.Second
	}

	threadSize, err := strconv.Atoi(params["number_thread"])
	if err != nil {
		threadSize = 50
	} else if threadSize > 5000 || threadSize < 1 {
		threadSize = 2
	}

	creds := []credentials.Provider{
		cred,
		&credentials.EnvProvider{},
		defaults.RemoteCredProvider(*defaults.Config(), defaults.Handlers()),
	}
	config := &aws.Config{
		Credentials:                   credentials.NewChainCredentials(creds),
		CredentialsChainVerboseErrors: aws.Bool(true),
		S3ForcePathStyle:              aws.Bool(true),
		Region:                        aws.String("default"),
	}
	if endpoint != "" {
		config.Endpoint = aws.String(endpoint)
	}
	t := &tls.Config{}
	if tlsCertThumb == "" {
		t.InsecureSkipVerify = true
		common.Log.Warning("plg_backend_brickstor::Init TLS certificate verification is disabled")
	} else {
		t.InsecureSkipVerify = true // required to use VerifyPeerCertificate
		t.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			sha256sum := sha256.Sum256(cert.Raw)
			sha256Thumb := hex.EncodeToString(sha256sum[:])
			if strings.EqualFold(sha256Thumb, tlsCertThumb) {
				return nil
			}
			return fmt.Errorf("certificate is not trusted; sha256 thumbprint=%s", sha256Thumb)
		}
	}
	config.HTTPClient = &http.Client{Transport: &http.Transport{
		TLSClientConfig: t,
	}}
	awsSession, err := session.NewSession(config)
	if err != nil {
		return nil, err
	}
	backend := &BsrBackend{
		config:     config,
		client:     s3.New(awsSession),
		uploader:   s3manager.NewUploader(awsSession),
		Context:    app.Context,
		threadSize: threadSize,
		timeout:    timeout,
	}
	return backend, nil
}

// type AssumeRoleWithLDAPIdentityInput struct {
// 	_               struct{} `type:"structure"`
// 	Username        *string  `type:"string" required:"true"`
// 	Password        *string  `type:"string" required:"true"`
// 	DurationSeconds *int64   `type:"integer"`
// }

// type AssumeRoleWithLDAPIdentityOutput struct {
// 	_           struct{}         `type:"structure"`
// 	Credentials *sts.Credentials `type:"structure"`
// }

// func (bsr BsrBackend) stsAssumeRoleWithLDAP(user, password string) (*credentials.StaticProvider, error) {
// 	op := &request.Operation{
// 		Name:       "AssumeRoleWithLDAPIdentity",
// 		HTTPMethod: "POST",
// 		HTTPPath:   "/",
// 	}
// 	in := &AssumeRoleWithLDAPIdentityInput{
// 		Username: aws.String(user),
// 		Password: aws.String(password),
// 	}
// 	out := &AssumeRoleWithLDAPIdentityOutput{}
// 	req := bsr.client.NewRequest(op, in, out)
// 	err := req.Send()
// 	if err != nil {
// 		return nil, handlerAwsError(err)
// 	}
// 	return &credentials.StaticProvider{Value: credentials.Value{
// 		AccessKeyID:     *out.Credentials.AccessKeyId,
// 		SecretAccessKey: *out.Credentials.SecretAccessKey,
// 		ProviderName:    "BrickStor LDAP?",
// 	}}, nil
// }

func (bsr BsrBackend) LoginForm() common.Form {
	return common.Form{
		Elmnts: []common.FormElement{
			{
				Name:  "type",
				Type:  "hidden",
				Value: "brickstor",
			},
			{
				Name:        "username",
				Type:        "text",
				Placeholder: "Username",
			},
			{
				Name:        "password",
				Type:        "password",
				Placeholder: "Password",
			},
			{
				Id:          "s3_endpoint",
				Name:        "endpoint",
				Type:        "text",
				Placeholder: "Endpoint",
			},
			{
				Id:          "s3_number_thread",
				Name:        "number_thread",
				Type:        "text",
				Placeholder: "Num. Thread",
			},
			{
				Id:          "s3_timeout",
				Name:        "timeout",
				Type:        "number",
				Placeholder: "List Object Timeout",
			},
			{
				Id:          "tls_cert_thumbprint",
				Name:        "cert_thumbprint",
				Type:        "text",
				Placeholder: "BrickStor TLS certificate thumbprint; if not provided verification is disabled",
			},
		},
	}
}

type RacktopHeadObjectOutput struct {
	BsrMarkings []string
}

// TODO: replace with own method which able to error ex: Head()
func (bsr BsrBackend) Meta(path string) common.Metadata {
	p := bsr.path(filepath.Clean(path))

	common.Log.Debug("plg_backend_brickstor::Meta begin bucket=%s path=%s", p.bucket, p.path)

	if p.bucket == "" {
		return common.Metadata{}
	}
	if p.path == "" {
		// TODO: this is not a valid request
		// ideally it should error, the UI should hide Meta option for buckets
		p.path = "/."
	}
	input := &s3.HeadObjectInput{
		Bucket: aws.String(p.bucket),
		Key:    aws.String(p.path),
	}
	obj, err := bsr.client.HeadObjectWithContext(bsr.Context, input)
	if err != nil {
		common.Log.Debug("plg_backend_brickstor::Meta head object error=%s bucket=%s path=%s", err, p.bucket, p.path)
		awsErr, ok := err.(awserr.Error)
		if !ok {
			return common.Metadata{}
		}
		if awsErr.Code() == "NotFound" {
			return common.Metadata{}
		}
		return common.Metadata{}
	}

	attr := make(map[common.Attribute]any)
	if obj.ContentLength != nil {
		attr[common.AttrSizeBytes] = *obj.ContentLength
	}
	if obj.LastModified != nil {
		attr[common.AttrLastModified] = obj.LastModified.Unix()
	}
	return common.Metadata{
		Attributes: attr,
		Markings:   []string{"confidential"}, // FIXME: this is a mock to be removed later
	}
}

type ListObjectsV2Output struct {
	s3.ListObjectsV2Output
	Contents       []*CustomObject `type:"list" flattened:"true"`
	CommonPrefixes []*CustomPrefix `type:"list" flattened:"true"`
}

type CustomObject struct {
	s3.Object
	Markings []*string `type:"list"`
}

type CustomPrefix struct {
	s3.CommonPrefix
	Markings []*string `type:"list"`
}

func (bsr BsrBackend) Ls(path string) (files []os.FileInfo, err error) {
	files = make([]os.FileInfo, 0)
	p := bsr.path(path)
	common.Log.Debug("plg_backend_brickstor::Ls bucket=%s path=%s", p.bucket, p.path)
	if p.bucket == "" {
		b, err := bsr.client.ListBuckets(&s3.ListBucketsInput{})
		if err != nil {
			common.Log.Debug("plg_backend_brickstor::Ls buckets error=%v", err)
			return nil, handlerAwsError(err)
		}
		for _, bucket := range b.Buckets {
			files = append(files, &common.File{
				FName: *bucket.Name,
				FType: "directory",
				FTime: bucket.CreationDate.Unix(),
			})
		}
		return files, nil
	}
	req, _ := bsr.client.ListObjectsV2Request(&s3.ListObjectsV2Input{
		Bucket:    aws.String(p.bucket),
		Prefix:    aws.String(p.path),
		Delimiter: aws.String("/"),
	})
	req.SetContext(bsr.Context)
	req.Handlers.Unmarshal.Clear()
	req.Handlers.Unmarshal.PushBack(func(r *request.Request) {
		output := &ListObjectsV2Output{}
		bodyBytes, err := io.ReadAll(r.HTTPResponse.Body)
		if err != nil {
			r.Error = err
			return
		}
		if err := xml.Unmarshal(bodyBytes, output); err != nil {
			r.Error = err
			return
		}
		// FIXME: this is a mock to be removed later
		for i, obj := range output.Contents {
			if strings.HasSuffix(*obj.Key, ".pdf") {
				output.Contents[i].Markings = []*string{
					aws.String("confidential"),
				}
			}
		}
		r.Data = output
	})
	err = req.Send()
	if err != nil {
		return nil, handlerAwsError(err)
	}
	res, ok := req.Data.(*ListObjectsV2Output)
	if !ok {
		common.Log.Debug("plg_backend_brickstor::Ls invalid response bucket=%s path=%s data=%v",
			p.bucket, p.path, req.Data)
		return nil, fmt.Errorf("invalid response from ListObjectsV2")
	}
	for i, obj := range res.Contents {
		if i == 0 && *obj.Key == p.path {
			continue
		}
		common.Log.Debug("plg_backend_brickstor::Ls object key=%s markings=%v", *obj.Key, obj.Markings)
		var size int64 = -1
		if obj.Size != nil {
			size = *obj.Size
		}
		files = append(files, &common.File{
			FName:        filepath.Base(*obj.Key),
			FType:        "file",
			FTime:        obj.LastModified.Unix(),
			FSize:        size,
			WithMarkings: len(obj.Markings) > 0,
		})
	}
	for _, obj := range res.CommonPrefixes {
		files = append(files, &common.File{
			FName:        filepath.Base(*obj.Prefix),
			FType:        "directory",
			FTime:        0,
			WithMarkings: len(obj.Markings) > 0,
		})
	}
	common.Log.Debug("plg_backend_brickstor::Ls bucket=%s path=%s files=%d error=%v", p.bucket, p.path, len(files), err)
	return files, err
}

// TODO: we can send markings metadata using custom reader
// to allow UI to show on the file preview page banner like "confidential"
func (bsr BsrBackend) Cat(path string) (io.ReadCloser, error) {
	p := bsr.path(path)
	input := &s3.GetObjectInput{
		Bucket: aws.String(p.bucket),
		Key:    aws.String(p.path),
	}
	obj, err := bsr.client.GetObjectWithContext(bsr.Context, input)
	if err != nil {
		return nil, handlerAwsError(err)
	}
	return obj.Body, nil
}

func (bsr BsrBackend) Mkdir(path string) error {
	p := bsr.path(path)
	if p.bucket == "" || p.path == "" {
		return common.ErrNotSupported
	}
	_, err := bsr.client.PutObject(&s3.PutObjectInput{
		Bucket: aws.String(p.bucket),
		Key:    aws.String(p.path),
	})
	return handlerAwsError(err)
}

func (bsr BsrBackend) Rm(path string) error {
	p := bsr.path(path)
	if p.bucket == "" {
		return common.ErrNotFound
	}
	// CASE 1: remove a file
	if !strings.HasSuffix(path, "/") {
		_, err := bsr.client.DeleteObject(&s3.DeleteObjectInput{
			Bucket: aws.String(p.bucket),
			Key:    aws.String(p.path),
		})
		return err
	}
	// CASE 2: remove a folder
	jobChan := make(chan S3Path, bsr.threadSize)
	errChan := make(chan error, bsr.threadSize)
	ctx, cancel := context.WithCancel(bsr.Context)
	defer cancel()
	var wg sync.WaitGroup
	for i := 1; i <= bsr.threadSize; i++ {
		wg.Add(1)
		go func() {
			for spath := range jobChan {
				if ctx.Err() != nil {
					continue
				}
				if _, err := bsr.client.DeleteObject(&s3.DeleteObjectInput{
					Bucket: aws.String(spath.bucket),
					Key:    aws.String(spath.path),
				}); err != nil {
					cancel()
					errChan <- err
				}
			}
			wg.Done()
		}()
	}
	err := bsr.client.ListObjectsV2PagesWithContext(
		bsr.Context,
		&s3.ListObjectsV2Input{
			Bucket: aws.String(p.bucket),
			Prefix: aws.String(p.path),
		},
		func(objs *s3.ListObjectsV2Output, lastPage bool) bool {
			if ctx.Err() != nil {
				return false
			}
			for _, object := range objs.Contents {
				jobChan <- S3Path{p.bucket, *object.Key}
			}
			return aws.BoolValue(objs.IsTruncated)
		},
	)
	close(jobChan)
	wg.Wait()
	close(errChan)
	if err != nil {
		return handlerAwsError(err)
	}
	for err := range errChan {
		return handlerAwsError(err)
	}
	if p.path == "" {
		return common.ErrNotSupported
	}
	return nil
}

func (bsr BsrBackend) Mv(from string, to string) error {
	if from == to {
		return nil
	}
	f := bsr.path(from)
	t := bsr.path(to)

	// CASE 1: Rename a bucket
	if f.path == "" {
		return common.ErrNotSupported
	}
	// CASE 2: Rename/Move a file
	if !strings.HasSuffix(from, "/") {
		input := &s3.CopyObjectInput{
			CopySource: aws.String(fmt.Sprintf("%s/%s", f.bucket, f.path)),
			Bucket:     aws.String(t.bucket),
			Key:        aws.String(t.path),
		}
		_, err := bsr.client.CopyObject(input)
		if err != nil {
			return err
		}
		_, err = bsr.client.DeleteObject(&s3.DeleteObjectInput{
			Bucket: aws.String(f.bucket),
			Key:    aws.String(f.path),
		})
		return err
	}
	// CASE 3: Rename/Move a folder
	jobChan := make(chan []S3Path, bsr.threadSize)
	errChan := make(chan error, bsr.threadSize)
	ctx, cancel := context.WithCancel(bsr.Context)
	defer cancel()
	var wg sync.WaitGroup
	for i := 1; i <= bsr.threadSize; i++ {
		wg.Add(1)
		go func() {
			for spath := range jobChan {
				if ctx.Err() != nil {
					continue
				}
				input := &s3.CopyObjectInput{
					CopySource: aws.String(fmt.Sprintf("%s/%s", spath[0].bucket, spath[0].path)),
					Bucket:     aws.String(spath[1].bucket),
					Key:        aws.String(spath[1].path),
				}
				_, err := bsr.client.CopyObject(input)
				if err != nil {
					cancel()
					errChan <- err
					continue
				}
				_, err = bsr.client.DeleteObject(&s3.DeleteObjectInput{
					Bucket: aws.String(spath[0].bucket),
					Key:    aws.String(spath[0].path),
				})
				if err != nil {
					cancel()
					errChan <- err
					continue
				}
			}
			wg.Done()
		}()
	}
	err := bsr.client.ListObjectsV2PagesWithContext(
		bsr.Context,
		&s3.ListObjectsV2Input{
			Bucket: aws.String(f.bucket),
			Prefix: aws.String(f.path),
		},
		func(objs *s3.ListObjectsV2Output, lastPage bool) bool {
			if ctx.Err() != nil {
				return false
			}
			for _, object := range objs.Contents {
				jobChan <- []S3Path{
					{f.bucket, *object.Key},
					{t.bucket, t.path + strings.TrimPrefix(*object.Key, f.path)},
				}
			}
			return aws.BoolValue(objs.IsTruncated)
		},
	)
	close(jobChan)
	wg.Wait()
	close(errChan)
	if err != nil {
		return handlerAwsError(err)
	}
	for err := range errChan {
		return handlerAwsError(err)
	}
	return nil
}

func (bsr BsrBackend) Touch(path string) error {
	p := bsr.path(path)
	input := &s3.PutObjectInput{
		Body:          strings.NewReader(""),
		ContentLength: aws.Int64(0),
		Bucket:        aws.String(p.bucket),
		Key:           aws.String(p.path),
		ContentType:   aws.String(common.GetMimeType(path)),
	}
	_, err := bsr.client.PutObject(input)
	return handlerAwsError(err)
}

func (bsr BsrBackend) Save(path string, file io.Reader) error {
	p := bsr.path(path)
	if p.bucket == "" {
		return common.ErrNotValid
	}
	input := s3manager.UploadInput{
		Body:        file,
		Bucket:      aws.String(p.bucket),
		Key:         aws.String(p.path),
		ContentType: aws.String(common.GetMimeType(path)),
	}
	_, err := bsr.uploader.Upload(&input)
	return handlerAwsError(err)
}

type S3Path struct {
	bucket string
	path   string
}

func (s BsrBackend) path(p string) S3Path {
	sp := strings.Split(p, "/")
	bucket := ""
	if len(sp) > 1 {
		bucket = sp[1]
	}
	path := ""
	if len(sp) > 2 {
		path = strings.Join(sp[2:], "/")
	}
	return S3Path{
		bucket,
		path,
	}
}

func handlerAwsError(err error) error {
	if err == nil {
		return nil
	}
	awsErr, ok := err.(awserr.Error)
	if ok {
		switch awsErr.Code() {
		case "AccessDenied":
			return common.ErrNotAllowed
		case "InvalidObjectState":
			return common.ErrNotReachable
		case "NotFound":
			return common.ErrNotFound
		}
	}
	return err
}
