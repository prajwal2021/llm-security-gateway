package events

import "github.com/twmb/franz-go/pkg/kmsg"

func kgoMetadataRequest(topic string) *kmsg.MetadataRequest {
	req := kmsg.NewPtrMetadataRequest()
	t := kmsg.NewMetadataRequestTopic()
	t.Topic = kmsg.StringPtr(topic)
	req.Topics = append(req.Topics, t)
	return req
}

func partitionCount(resp kmsg.Response, topic string) int {
	md, ok := resp.(*kmsg.MetadataResponse)
	if !ok {
		return -1
	}
	for _, t := range md.Topics {
		if t.Topic != nil && *t.Topic == topic {
			return len(t.Partitions)
		}
	}
	return -1
}
