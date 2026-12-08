%%writefile ioe_threat_model.py
#!/usr/bin/env python3
from pytm import (
    TM,
    Actor,
    Boundary,
    Classification,
    Data,
    Dataflow,
    Datastore,
    Process,
    Server,
)

tm = TM("IoE Space Threat Model")
tm.description = (
    "Automated OWASP pytm threat model for the IoE Space architecture covering "
    "Personal Space, Dispatcher, ServiceDiscovery, Recommender, ContextAggregator, "
    "ContextInferenceEngine, TrustManager, and Solid POD."
)
tm.isOrdered = True
tm.mergeResponses = True

# 1. Trust Boundaries
machine_boundary = Boundary("Machine Trust Boundary")
internet_services_boundary = Boundary("Internet Boundary (Services)")
internet_storage_boundary = Boundary("Internet Boundary (Storage)")

# 2. External Entities & Datastores
personal_space = Actor("Personal Space")
personal_space.inBoundary = machine_boundary

registry_service = Server("Registry Service")
registry_service.inBoundary = internet_services_boundary
registry_service.isHardened = False

remote_service = Server("Remote Service")
remote_service.inBoundary = internet_services_boundary
remote_service.isHardened = False

solid_pod = Datastore("Solid POD")
solid_pod.inBoundary = internet_storage_boundary
solid_pod.storesPII = True
solid_pod.isEncryptedAtRest = True
solid_pod.controls.hasAccessControl = True

# 3. Internal Processes (1.0 - 6.0)
dispatcher = Process("Dispatcher 1.0")
dispatcher.controls.isAuthenticated = True
dispatcher.controls.hasAccessControl = True

service_discovery = Process("ServiceDiscovery 2.0")
recommender = Process("Recommender 3.0")
context_aggregator = Process("ContextAggregator 4.0")

context_inference = Process("ContextInferenceEngine 5.0")
context_inference.processesPersonalData = True

trust_manager = Process("TrustManager 6.0")

# 4. Data Objects
query_data = Data("Service Search Query", classification=Classification.PUBLIC)
service_list_data = Data("Service List", classification=Classification.PUBLIC)
sub_data = Data("Subscription ID", classification=Classification.RESTRICTED)
context_data = Data("User Context & Activity", classification=Classification.SENSITIVE, isPII=True)
history_data = Data("Historical Context Records", classification=Classification.SENSITIVE, isPII=True)
service_payload = Data("Service Access Message", classification=Classification.RESTRICTED)
trust_data = Data("Trust Values & ACL", classification=Classification.SECRET)

# 5. Data Flows (1a - 5e)
# Group 1: Service Discovery
f_1a = Dataflow(personal_space, dispatcher, "1a. Search for Service")
f_1a.protocol = "HTTPS"
f_1a.dstPort = 443
f_1a.data = query_data

f_1b = Dataflow(dispatcher, service_discovery, "1b. searchService(serviceType)")
f_1b.protocol = "HTTPS"
f_1b.data = query_data

f_1c = Dataflow(service_discovery, registry_service, "1c. Search Registry")
f_1c.protocol = "HTTPS"
f_1c.dstPort = 443
f_1c.data = query_data

f_1d = Dataflow(registry_service, service_discovery, "1d. List")
f_1d.protocol = "HTTPS"
f_1d.data = service_list_data
f_1d.responseTo = f_1c

f_1e = Dataflow(service_discovery, dispatcher, "1e. Filtered List")
f_1e.protocol = "HTTPS"
f_1e.data = service_list_data
f_1e.responseTo = f_1b

f_1f = Dataflow(dispatcher, personal_space, "1f. serviceList")
f_1f.protocol = "HTTPS"
f_1f.data = service_list_data
f_1f.responseTo = f_1a

# Group 2: Service Subscription
f_2a = Dataflow(personal_space, dispatcher, "2a. subscribeService(ServiceID)")
f_2a.protocol = "HTTPS"
f_2a.dstPort = 443
f_2a.data = sub_data

f_2b = Dataflow(dispatcher, remote_service, "2b. Register With Service")
f_2b.protocol = "HTTPS"
f_2b.dstPort = 443
f_2b.data = sub_data

f_2c = Dataflow(remote_service, dispatcher, "2c. Registration ID")
f_2c.protocol = "HTTPS"
f_2c.data = sub_data
f_2c.responseTo = f_2b

f_2d = Dataflow(dispatcher, personal_space, "2d. Status")
f_2d.protocol = "HTTPS"
f_2d.data = sub_data
f_2d.responseTo = f_2a

# Group 3: Context & Recommendations
f_3a = Dataflow(personal_space, recommender, "3a. generateRecomendations()")
f_3a.protocol = "HTTPS"
f_3a.data = context_data

f_3b = Dataflow(recommender, context_aggregator, "3b. gatherContext()")
f_3b.protocol = "HTTPS"
f_3b.data = context_data

f_3c = Dataflow(context_aggregator, recommender, "3c. Current Context")
f_3c.protocol = "HTTPS"
f_3c.data = context_data
f_3c.responseTo = f_3b

f_3d = Dataflow(recommender, context_inference, "3d. recognizeContext(currentContext)")
f_3d.protocol = "HTTPS"
f_3d.data = context_data

f_3e = Dataflow(context_inference, solid_pod, "3e. Access History")
f_3e.protocol = "HTTPS"
f_3e.dstPort = 443
f_3e.data = history_data

f_3f = Dataflow(solid_pod, context_inference, "3f. History")
f_3f.protocol = "HTTPS"
f_3f.data = history_data
f_3f.responseTo = f_3e

f_3g = Dataflow(context_inference, recommender, "3g. Activity, Confidence")
f_3g.protocol = "HTTPS"
f_3g.data = context_data
f_3g.responseTo = f_3d

f_3h_rec = Dataflow(recommender, personal_space, "3h. Recomendations")
f_3h_rec.protocol = "HTTPS"
f_3h_rec.data = context_data
f_3h_rec.responseTo = f_3a

f_3h_hist = Dataflow(context_inference, solid_pod, "3h. Update History")
f_3h_hist.protocol = "HTTPS"
f_3h_hist.dstPort = 443
f_3h_hist.data = history_data

# Group 4: Service Execution
f_4a = Dataflow(personal_space, dispatcher, "4a. accessService(serviceID, message)")
f_4a.protocol = "HTTPS"
f_4a.dstPort = 443
f_4a.data = service_payload

f_4b = Dataflow(dispatcher, remote_service, "4b. Access Service")
f_4b.protocol = "HTTPS"
f_4b.dstPort = 443
f_4b.data = service_payload

f_4c = Dataflow(remote_service, dispatcher, "4c. Response")
f_4c.protocol = "HTTPS"
f_4c.data = service_payload
f_4c.responseTo = f_4b

f_4d = Dataflow(dispatcher, personal_space, "4d. serviceResponse")
f_4d.protocol = "HTTPS"
f_4d.data = service_payload
f_4d.responseTo = f_4a

# Group 5: Trust & ACL Management
f_5a = Dataflow(personal_space, dispatcher, "5a. Get Trust Values")
f_5a.protocol = "HTTPS"
f_5a.data = trust_data

f_5b = Dataflow(dispatcher, trust_manager, "5b. calculateTrust()")
f_5b.protocol = "HTTPS"
f_5b.data = trust_data

f_5c = Dataflow(trust_manager, dispatcher, "5c. trustValues")
f_5c.protocol = "HTTPS"
f_5c.data = trust_data
f_5c.responseTo = f_5b

f_5d = Dataflow(dispatcher, personal_space, "5d. setACL(userID)")
f_5d.protocol = "HTTPS"
f_5d.data = trust_data
f_5d.responseTo = f_5a

f_5e = Dataflow(dispatcher, solid_pod, "5e. Update ACL")
f_5e.protocol = "HTTPS"
f_5e.dstPort = 443
f_5e.data = trust_data

if __name__ == "__main__":
    tm.process()